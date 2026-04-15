"""SQLAlchemy models for database entities."""
from sqlalchemy import Column, Integer, String
from database import Base


class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password = Column(String, nullable=False)
from backend.database import Base

class User(Base):
    """User model representing a registered user in the system.
    
    Attributes:
        id: Unique identifier (primary key)
        username: Unique username for login (indexed)
        password: Bcrypt hashed password
    """
    __tablename__ = "users"
 
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password = Column(String, nullable=False)