# scripts/check_rss_data.py
from pymongo import MongoClient
from datetime import datetime

# Connect to MongoDB
client = MongoClient("mongodb://localhost:27017/")
db = client["osint"]        # adjust if your DB name is different
collection = db["rss_items"]  # adjust if your collection name differs

# Get last 5 items
docs = collection.find().sort("published_at", -1).limit(5)

print("\nLast 5 RSS Items in MongoDB:\n" + "-" * 40)
for doc in docs:
    print(f"[{doc.get('published_at', 'No Date')}] {doc.get('title', 'No Title')}")
    print(f" Source: {doc.get('source', 'Unknown')}")
    print(f" Link: {doc.get('link', 'No Link')}\n")

print(f"Total items in collection: {collection.count_documents({})}")
