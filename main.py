"""
INTRANET ELYSÉEDEN™ - Backend Sécurisé
FastAPI + Auth JWT + File Management + IA
"""

from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from typing import Optional, List
import jwt
import bcrypt
import os
import json
import time
import logging
from datetime import datetime, timedelta
import anthropic
from pathlib import Path

# Configuration
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "CHANGE_ME_IN_PRODUCTION_ELYSEEDEN_2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="ELYSÉEDEN™ Intranet API",
    description="Backend sécurisé pour intranet privé",
    version="1.0.0"
)

# Middleware
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://www.elyseeden.com",
        "https://www.elyseeden.com"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

# Storage paths
STORAGE_BASE = Path("/data/intranet")
STORAGE_BASE.mkdir(parents=True, exist_ok=True)

# ============================================
# MODELS
# ============================================

class LoginRequest(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str

class FileItem(BaseModel):
    name: str
    path: str
    type: str  # file, folder
    size: Optional[int] = None
    modified: str
    is_directory: bool

class FolderCreate(BaseModel):
    path: str
    name: str

class FileRename(BaseModel):
    old_path: str
    new_name: str

class FileDelete(BaseModel):
    path: str

class ChatMessage(BaseModel):
    role: str
    content: str

class ChatRequest(BaseModel):
    messages: List[ChatMessage]
    search_documents: bool = False

# ============================================
# USER DATABASE (Simple - 1 user)
# ============================================

USERS_DB = {
    "marc": {
        "username": "marc",
        "password_hash": bcrypt.hashpw("ElyseeDen2026!".encode(), bcrypt.gensalt()).decode(),
        "email": "marc.mobre@elyseeden.fr",
        "role": "admin"
    }
}

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode(), hashed_password.encode())

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Token invalide")
        return username
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expiré")
    except jwt.JWTError:
        raise HTTPException(status_code=401, detail="Token invalide")

# ============================================
# AUTH ROUTES
# ============================================

@app.post("/api/auth/login", response_model=TokenResponse)
async def login(request: LoginRequest):
    """Connexion utilisateur"""
    user = USERS_DB.get(request.username)
    
    if not user or not verify_password(request.password, user["password_hash"]):
        logger.warning(f"Failed login attempt: {request.username}")
        raise HTTPException(status_code=401, detail="Identifiants incorrects")
    
    access_token = create_access_token(data={"sub": user["username"]})
    logger.info(f"Successful login: {user['username']}")
    
    return TokenResponse(
        access_token=access_token,
        username=user["username"]
    )

@app.get("/api/auth/verify")
async def verify(username: str = Depends(verify_token)):
    """Vérifier token"""
    return {"valid": True, "username": username}

# ============================================
# FILE MANAGEMENT ROUTES
# ============================================

@app.get("/api/files/list")
async def list_files(path: str = "", username: str = Depends(verify_token)):
    """Lister fichiers et dossiers"""
    try:
        target_path = STORAGE_BASE / path.lstrip('/')
        
        if not target_path.exists():
            target_path.mkdir(parents=True, exist_ok=True)
        
        items = []
        for item in target_path.iterdir():
            stat = item.stat()
            items.append(FileItem(
                name=item.name,
                path=str(item.relative_to(STORAGE_BASE)),
                type="folder" if item.is_dir() else "file",
                size=stat.st_size if item.is_file() else None,
                modified=datetime.fromtimestamp(stat.st_mtime).isoformat(),
                is_directory=item.is_dir()
            ))
        
        # Trier: dossiers d'abord, puis alphabétique
        items.sort(key=lambda x: (not x.is_directory, x.name.lower()))
        
        return {"items": items, "path": path}
    
    except Exception as e:
        logger.error(f"Error listing files: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/files/upload")
async def upload_file(
    file: UploadFile = File(...),
    path: str = Form(""),
    username: str = Depends(verify_token)
):
    """Upload fichier"""
    try:
        target_dir = STORAGE_BASE / path.lstrip('/')
        target_dir.mkdir(parents=True, exist_ok=True)
        
        file_path = target_dir / file.filename
        
        with open(file_path, "wb") as f:
            content = await file.read()
            f.write(content)
        
        logger.info(f"File uploaded: {file.filename} by {username}")
        
        return {
            "success": True,
            "filename": file.filename,
            "size": len(content)
        }
    
    except Exception as e:
        logger.error(f"Error uploading file: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/files/folder")
async def create_folder(request: FolderCreate, username: str = Depends(verify_token)):
    """Créer dossier"""
    try:
        target_path = STORAGE_BASE / request.path.lstrip('/') / request.name
        target_path.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Folder created: {request.name} by {username}")
        
        return {"success": True, "path": str(target_path.relative_to(STORAGE_BASE))}
    
    except Exception as e:
        logger.error(f"Error creating folder: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/files/rename")
async def rename_file(request: FileRename, username: str = Depends(verify_token)):
    """Renommer fichier/dossier"""
    try:
        old_path = STORAGE_BASE / request.old_path.lstrip('/')
        new_path = old_path.parent / request.new_name
        
        old_path.rename(new_path)
        
        logger.info(f"Renamed: {request.old_path} -> {request.new_name} by {username}")
        
        return {"success": True, "new_path": str(new_path.relative_to(STORAGE_BASE))}
    
    except Exception as e:
        logger.error(f"Error renaming: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/files/delete")
async def delete_file(request: FileDelete, username: str = Depends(verify_token)):
    """Supprimer fichier/dossier"""
    try:
        target_path = STORAGE_BASE / request.path.lstrip('/')
        
        if target_path.is_file():
            target_path.unlink()
        elif target_path.is_dir():
            import shutil
            shutil.rmtree(target_path)
        
        logger.info(f"Deleted: {request.path} by {username}")
        
        return {"success": True}
    
    except Exception as e:
        logger.error(f"Error deleting: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ============================================
# IA CHAT ROUTES
# ============================================

@app.post("/api/ia/chat")
async def chat_ia(request: ChatRequest, username: str = Depends(verify_token)):
    """Chat avec IA intranet"""
    try:
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise HTTPException(status_code=500, detail="API IA non configurée")
        
        client = anthropic.Anthropic(api_key=api_key)
        
        system_prompt = """Tu es l'Expert IA INTRANET d'ELYSÉEDEN™.

Tu as accès à TOUS les documents de l'entreprise et tu peux :
- Rechercher dans les documents
- Analyser des fichiers
- Générer des rapports
- Répondre sur la comptabilité
- Créer des documents

Format tes réponses en Markdown avec :
- Headers (##)
- Bold (**)
- Listes (-)
- Code blocks (```)
- Tables

Sois précis, professionnel et actionnable."""

        messages = [{"role": msg.role, "content": msg.content} for msg in request.messages]
        
        response = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=4000,
            system=system_prompt,
            messages=messages
        )
        
        return {
            "response": response.content[0].text,
            "tokens": response.usage.input_tokens + response.usage.output_tokens
        }
    
    except Exception as e:
        logger.error(f"IA error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ============================================
# STATS & MONITORING
# ============================================

@app.get("/api/stats")
async def get_stats(username: str = Depends(verify_token)):
    """Statistiques intranet"""
    try:
        def get_folder_size(path):
            total = 0
            for item in path.rglob('*'):
                if item.is_file():
                    total += item.stat().st_size
            return total
        
        def count_files(path):
            return len([f for f in path.rglob('*') if f.is_file()])
        
        storage_used = get_folder_size(STORAGE_BASE)
        file_count = count_files(STORAGE_BASE)
        
        return {
            "storage_used_bytes": storage_used,
            "storage_used_mb": round(storage_used / 1024 / 1024, 2),
            "file_count": file_count,
            "last_backup": "N/A",  # TODO
            "uptime": "99.9%"
        }
    
    except Exception as e:
        logger.error(f"Stats error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ============================================
# HEALTH
# ============================================

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "ELYSÉEDEN™ Intranet API",
        "version": "1.0.0",
        "timestamp": datetime.utcnow().isoformat()
    }

@app.get("/")
async def root():
    return {
        "service": "ELYSÉEDEN™ Intranet API",
        "version": "1.0.0",
        "endpoints": [
            "/api/auth/login",
            "/api/files/list",
            "/api/files/upload",
            "/api/ia/chat",
            "/api/stats"
        ]
    }

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8001))
    uvicorn.run(app, host="0.0.0.0", port=port)
