import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler
from typing import List, Dict, Any, Tuple
import logging

logger = logging.getLogger("incident-clusterer")

class IncidentClusterer:
    """
    Utility to group related OSINT events into 'Incidents' or 'Narratives'.
    Uses semantic embeddings and metadata for clustering.
    """
    
    def __init__(self, eps: float = 0.35, min_samples: int = 1):
        """
        Args:
            eps: The maximum distance between two samples for one to be considered 
                 as in the neighborhood of the other. (Lower = tighter clusters)
            min_samples: The number of samples in a neighborhood for a point to be 
                         considered a core point.
        """
        self.eps = eps
        self.min_samples = min_samples

    def cluster_events(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Cluster events in the dataframe and add a 'cluster_id' column.
        Uses Hybrid approach: Embeddings (if available) + Entity/Keyword overlap.
        """
        if df.empty:
            return df
            
        df = df.copy()
        
        # 1. Feature Extraction
        features_list = []
        indices = []
        
        for idx, row in df.iterrows():
            # a. Semantic (Vector)
            nlp = row.get("nlp_analysis")
            embedding = []
            if nlp and isinstance(nlp, dict) and "embedding" in nlp:
                embedding = nlp["embedding"]
            
            # b. Entities/Keywords (Sparse)
            entities = []
            if nlp and isinstance(nlp, dict) and "entities" in nlp:
                # entities: List[Dict[str, str]] with 'text' and 'label'
                ents = nlp["entities"]
                if isinstance(ents, list):
                    for e in ents:
                        if isinstance(e, dict) and "text" in e:
                            entities.append(e["text"].lower())
                        elif isinstance(e, (list, tuple)) and len(e) > 0:
                            entities.append(str(e[0]).lower())
            
            kws = []
            if isinstance(row.get("matched_keywords"), dict):
                for cat_kws in row["matched_keywords"].values():
                    if isinstance(cat_kws, list):
                        kws.extend([kw.lower() for kw in cat_kws])
            
            # Combine components for a pseudo-feature set
            # If we have embeddings, we use them primarily
            if embedding:
                features_list.append(embedding)
                indices.append(idx)
            else:
                # If no embedding, we still want to cluster based on text overlap
                # For simplicity in this env, we'll try to find any embedding or 
                # we'll just use a small window-based similarity in Step 2.
                pass
        
        if not features_list:
            logger.warning("No embeddings found. Clustering by Entity overlap.")
            # Fallback: Simple Entity-based grouping
            df["cluster_id"] = -1
            group_map = {}
            for idx, row in df.iterrows():
                # Extract simple entities
                nlp = row.get("nlp_analysis", {})
                ent_text = ""
                if nlp and "entities" in nlp:
                    ents = nlp["entities"]
                    significant_ents = []
                    if isinstance(ents, list):
                        for e in ents:
                            if isinstance(e, dict):
                                if e.get("label") in ["ORG", "GPE", "PERSON"]:
                                    significant_ents.append(e.get("text", "").lower())
                            elif isinstance(e, (list, tuple)) and len(e) >= 2:
                                if e[1] in ["ORG", "GPE", "PERSON"]:
                                    significant_ents.append(str(e[0]).lower())
                    ent_text = " ".join(significant_ents)
                
                if ent_text and ent_text in group_map:
                    df.loc[idx, "cluster_id"] = group_map[ent_text]
                elif ent_text:
                    new_id = len(group_map)
                    group_map[ent_text] = new_id
                    df.loc[idx, "cluster_id"] = new_id
            
            # Fill remaining noise
            mask = df["cluster_id"] == -1
            if mask.any():
                max_id = df["cluster_id"].max()
                for i, idx in enumerate(df[mask].index):
                    df.loc[idx, "cluster_id"] = max_id + 1 + i
            return df
            
        # 2. Perform Vector Clustering
        X = np.array(features_list)
        # Using a slightly larger eps for DBSCAN if it was too strict
        clustering = DBSCAN(eps=self.eps, min_samples=self.min_samples, metric='cosine').fit(X)
        
        # 3. Map cluster IDs back
        df["cluster_id"] = -1
        for i, idx in enumerate(indices):
            df.loc[idx, "cluster_id"] = clustering.labels_[i]
            
        # Handle outliers
        noise_mask = df["cluster_id"] == -1
        if noise_mask.any():
            max_cluster = df["cluster_id"].max()
            noise_indices = df[noise_mask].index
            for i, idx in enumerate(noise_indices):
                df.loc[idx, "cluster_id"] = max_cluster + 1 + i
                
        return df

    def aggregate_clusters(self, clustered_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """
        Aggregate clustered posts into singular 'Incident Reports'.
        """
        if clustered_df.empty:
            return []
            
        incidents = []
        
        for cid in clustered_df["cluster_id"].unique():
            cluster_posts = clustered_df[clustered_df["cluster_id"] == cid]
            
            # Find representative post (highest threat score)
            top_post = cluster_posts.sort_values("threat_score", ascending=False).iloc[0]
            
            # Combine categories
            all_categories = set()
            for cats in cluster_posts["categories"]:
                if isinstance(cats, list):
                    all_categories.update(cats)
            
            # Combine keywords
            all_keywords = {}
            for kws in cluster_posts["matched_keywords"]:
                if isinstance(kws, dict):
                    for cat, kw_list in kws.items():
                        if cat not in all_keywords:
                            all_keywords[cat] = set()
                        all_keywords[cat].update(kw_list)
            
            # Clean keywords for JSON
            cleaned_keywords = {k: list(v) for k, v in all_keywords.items()}
            
            incident = {
                "cluster_id": int(cid),
                "title": top_post.get("title", "Unnamed Incident"),
                "summary": top_post.get("text", "")[:300] + "...",
                "threat_score": cluster_posts["threat_score"].mean(),
                "max_threat_score": cluster_posts["threat_score"].max(),
                "post_count": len(cluster_posts),
                "sources": list(cluster_posts["source"].unique()),
                "categories": list(all_categories),
                "matched_keywords": cleaned_keywords,
                "latest_update": cluster_posts["created_at"].max(),
                "first_detected": cluster_posts["created_at"].min(),
                "representative_url": top_post.get("url"),
                "has_xai": cluster_posts["xai_explanation"].notna().any(),
                "posts": cluster_posts.to_dict('records') # Keep raw posts for deep dive
            }
            
            incidents.append(incident)
            
        # Sort incidents by priority (max threat score * count weight)
        incidents.sort(key=lambda x: x["max_threat_score"], reverse=True)
        
        return incidents
