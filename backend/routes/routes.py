from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from database import get_db
from models import User
from schemas import AccountCreate, MessageResponse, UserLogin, TokenResponse, UserUpdate
from security import make_hash, verify_password, create_access_token, get_current_user

router = APIRouter()


# --- 1. SIGN UP ---
@router.post("/signup", response_model=MessageResponse)
def signup(user_data: AccountCreate, db: Session = Depends(get_db)):
    existing_user = db.query(User).filter(User.username == user_data.name).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already registered")

    new_user = User(
        username=user_data.name,
        password=make_hash(user_data.password)
    )
    db.add(new_user)
    db.commit()
    return {"message": "User created successfully"}


# --- 2. SIGN IN (LOGIN) ---
@router.post("/login", response_model=TokenResponse)
def login(login_data: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == login_data.username).first()

    if not user or not verify_password(login_data.password, user.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_access_token(data={"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}


# --- 3. UPDATE PROFILE (SECURED) ---
@router.put("/profile/update", response_model=MessageResponse)
def update_profile(
    update_data: UserUpdate, 
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    if update_data.name:
        duplicate = db.query(User).filter(User.username == update_data.name).first()
        if duplicate:
            raise HTTPException(status_code=400, detail="Name already taken")
        current_user.username = update_data.name

    if update_data.password:
        current_user.password = make_hash(update_data.password)

    db.commit()
    return {"message": "Profile updated successfully"}