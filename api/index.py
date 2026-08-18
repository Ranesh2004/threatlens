import sys
import os

# Add root directory to python path for Vercel Serverless Function imports
root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from backend.app.main import app

# Export FastAPI app for Vercel serverless execution
app = app
