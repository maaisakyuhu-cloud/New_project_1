
from fastapi import FastAPI
from database import Base, engine
from routes import router
from config import Config

# Create tables
Base.metadata.create_all(bind=engine)

app = FastAPI()

# Include router
app.include_router(router, prefix="/api/auth", tags=["auth"])


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
