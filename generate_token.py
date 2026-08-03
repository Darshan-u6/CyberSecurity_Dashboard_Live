from datetime import datetime, timedelta
from jose import jwt
import os

SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise ValueError("JWT_SECRET_KEY environment variable is not set.")

ALGORITHM = "HS256"

def create_token():
    expire = datetime.utcnow() + timedelta(days=30)
    data = {"sub": "irudayaraj", "role": "admin", "exp": expire}
    encoded_jwt = jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

print(create_token())
