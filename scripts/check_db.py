#!/usr/bin/env python3
"""
Script to check MongoDB database status and data
"""
import sys
from pathlib import Path

# Add project root to path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from pymongo import MongoClient
from datetime import datetime, timedelta
from bson import ObjectId
import json

def json_serial(obj):
    """JSON serializer for objects not serializable by default json code"""
    if isinstance(obj, (datetime, ObjectId)):
        return str(obj)
    raise TypeError(f"Type {type(obj)} not serializable")

def check_mongodb():
    """Check MongoDB connection and data"""
    try:
        # Connect to MongoDB
        client = MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=5000)
        
        # Test connection
        client.admin.command('ping')
        print("✅ MongoDB connection successful!")
        
        # Get database
        db = client["osint_india"]
        collection = db["threat_alerts"]
        
        # Get statistics
        total_count = collection.count_documents({})
        print(f"\n📊 Database Statistics:")
        print(f"   Total documents: {total_count}")
        
        if total_count == 0:
            print("\n⚠️  Database is empty. No data has been collected yet.")
            print("   Make sure:")
            print("   1. Docker is running")
            print("   2. MongoDB container is started")
            print("   3. Celery worker and beat are running")
            print("   4. RSS scraper has run at least once")
            return
        
        # Recent documents (last 24 hours)
        time_threshold = datetime.now() - timedelta(hours=24)
        recent_count = collection.count_documents({
            'created_at': {'$gte': time_threshold}
        })
        print(f"   Documents (last 24h): {recent_count}")
        
        # Documents with threat scores
        threat_count = collection.count_documents({
            'threat_score': {'$exists': True, '$gt': 0}
        })
        print(f"   Documents with threat scores: {threat_count}")
        
        # High threat documents
        high_threat_count = collection.count_documents({
            'threat_score': {'$gte': 5.0}
        })
        print(f"   High threat documents (≥5.0): {high_threat_count}")
        
        # XAI explanations
        xai_count = collection.count_documents({
            'xai_explanation': {'$exists': True, '$ne': None}
        })
        print(f"   Documents with XAI explanations: {xai_count}")
        
        # Sources breakdown
        print(f"\n📰 Sources Breakdown:")
        pipeline = [
            {'$group': {'_id': '$source', 'count': {'$sum': 1}}},
            {'$sort': {'count': -1}}
        ]
        sources = list(collection.aggregate(pipeline))
        for source in sources:
            print(f"   {source['_id'] or 'Unknown'}: {source['count']}")
        
        # Latest documents
        print(f"\n📄 Latest 5 Documents:")
        latest = collection.find().sort('created_at', -1).limit(5)
        for i, doc in enumerate(latest, 1):
            doc.pop('_id', None)  # Remove MongoDB _id for cleaner output
            created = doc.get('created_at', 'Unknown')
            if isinstance(created, datetime):
                created = created.strftime('%Y-%m-%d %H:%M:%S')
            title = doc.get('title', 'No title')[:60]
            score = doc.get('threat_score', 0)
            source = doc.get('source', 'Unknown')
            print(f"   {i}. [{created}] {title}...")
            print(f"      Source: {source} | Threat Score: {score}")
        
        # Date range
        print(f"\n📅 Date Range:")
        oldest = collection.find().sort('created_at', 1).limit(1)
        newest = collection.find().sort('created_at', -1).limit(1)
        
        oldest_doc = list(oldest)
        newest_doc = list(newest)
        
        if oldest_doc and newest_doc:
            oldest_date = oldest_doc[0].get('created_at')
            newest_date = newest_doc[0].get('created_at')
            if oldest_date and newest_date:
                print(f"   Oldest: {oldest_date}")
                print(f"   Newest: {newest_date}")
        
        # Sample document structure
        print(f"\n📋 Sample Document Structure:")
        sample = collection.find_one()
        if sample:
            sample.pop('_id', None)
            # Show only key fields
            key_fields = ['id', 'title', 'source', 'threat_score', 'is_threat', 
                          'created_at', 'xai_explanation']
            sample_short = {k: v for k, v in sample.items() if k in key_fields}
            print(f"   {json.dumps(sample_short, indent=2, default=json_serial)}")
        
        client.close()
        
    except Exception as e:
        print(f"❌ Error connecting to MongoDB: {e}")
        print("\n💡 Troubleshooting:")
        print("   1. Check if Docker is running: docker ps")
        print("   2. Check if MongoDB container is running: docker ps | findstr mongo")
        print("   3. Start MongoDB container: docker start mongo-osint")
        print("   4. Or create it: docker run -d --name mongo-osint -p 27017:27017 mongo:6")

if __name__ == "__main__":
    check_mongodb()
