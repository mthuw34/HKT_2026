import os
os.environ["APP_ENV"]="test"
os.environ["JWT_SECRET"]="test-jwt-secret-that-is-at-least-32-bytes"
os.environ["INDICATOR_PEPPER"]="test-pepper-never-used-in-production"
os.environ.pop("ANTHROPIC_API_KEY",None)
