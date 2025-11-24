from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.future import select
from typing import List
from datetime import timedelta
from starlette.middleware.cors import CORSMiddleware

from main import app
from database import get_db, async_session_maker
from models import User, Token as TokenModel, UserRole
from schemas import UserCreate, UserResponse, UserLogin, Token, UserUpdate
from auth import (
    get_password_hash,
    verify_password,
    create_access_token,
    access_token_expire_minutes
)
from permission import (
    get_current_user,
    require_user,
    require_moderator,
    require_admin,
    can_manage_users
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,  # Разрешите куки (если необходимо)
    allow_methods=["*"],  # Разрешите все методы (GET, POST, PUT, DELETE и т.д.)
    allow_headers=["*"],  # Разрешите все заголовки
)


@app.on_event("startup")
async def startup_event():
    await create_initial_admin()


# Функция для создания администратора
async def create_initial_admin():
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.username == "admin"))
        admin_user = result.scalar_one_or_none()

        if not admin_user:
            hashed_password = get_password_hash("admin123")
            admin_user = User(
                username="admin",
                hashed_password=hashed_password,
                role=UserRole.ADMIN
            )
            db.add(admin_user)
            await db.commit()

#публичные api
@app.post("/register", response_model=UserResponse)
async def register(user: UserCreate, db: Session = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == user.username))
    db_user_username = result.scalar_one_or_none()
    if db_user_username:
        raise HTTPException(
            status_code=400,
            detail="Username already taken"
        )
    hashed_password = get_password_hash(user.password)
    db_user = User(
        username=user.username,
        hashed_password=hashed_password,
        role=user.role
    )
    db.add(db_user)
    await db.commit()
    await db.refresh(db_user)
    return db_user

@app.post("/login", response_model=Token)
async def login(user_data: UserLogin, db: Session = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == user_data.username))
    user = result.scalar_one_or_none()
    if not user or not verify_password(user_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect login or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="account is not active"
        )

    access_token_expires = timedelta(minutes=int(access_token_expire_minutes))
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=access_token_expires
    )

    db_token = TokenModel(user_id=user.id, token=access_token)
    db.add(db_token)
    await db.commit()

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": user
    }

@app.post("/logout")
async def logout(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    await db.execute(select(TokenModel).where(TokenModel.user_id == current_user.id))
    await db.commit()
    return {"message": "Successfully logged out"}

@app.get("/users/me", response_model=UserResponse)
async def read_users_me(current_user: User = Depends(require_user)):
    return current_user

#для авторизованных
@app.put("/users/me", response_model=UserResponse)
async def update_user_me(
        user_update: UserUpdate,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db)
):
    update_data = user_update.dict(exclude_unset=True, exclude_none=True)

    restricted_fields = ['role', 'is_active']
    for field in restricted_fields:
        update_data.pop(field, None)

    if 'username' in update_data:
        result = await db.execute(
            select(User).where(
                User.username == update_data['username'],
                User.id != current_user.id
            )
        )
        existing_user = result.scalar_one_or_none()
        if existing_user:
            raise HTTPException(status_code=400, detail="Username already taken")

    for field, value in update_data.items():
        setattr(current_user, field, value)

    await db.commit()
    await db.refresh(current_user)
    return current_user

#для модеров и админов
@app.get("/users/", response_model=List[UserResponse])
async def read_users(
        skip: int = 0,
        limit: int = 100,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db)
):
    result = await db.execute(select(User).offset(skip).limit(limit))
    users = result.scalars().all()
    return users


@app.put("/users/{user_id}", response_model=UserResponse)
async def update_user(
        user_id: int,
        user_update: UserUpdate,
        current_user: User = Depends(can_manage_users),
        db: Session = Depends(get_db)
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    update_data = user_update.dict(exclude_unset=True, exclude_none=True)

    if current_user.role == UserRole.MODERATOR:
        if 'role' in user_update.dict(exclude_unset=True):
            if user_update.role == UserRole.ADMIN:
                raise HTTPException(
                    status_code=403,
                    detail="Moderator cannot assign admin role"
                )

    for field, value in update_data.items():
        setattr(user, field, value)

    await db.commit()
    await db.refresh(user)
    return user

#только для админов
@app.delete("/users/{user_id}")
async def delete_user(
        user_id: int,
        current_user: User = Depends(require_admin),
        db: Session = Depends(get_db)
):
    if current_user.id == user_id:
        raise HTTPException(
            status_code=400,
            detail="Cannot delete your account"
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    await db.delete(user)
    await db.commit()
    return {"message": "User delete successfully"}

@app.post("/users/{user_id}/promote")
async def promote_user(
    user_id: int,
    new_role: UserRole,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    user.role = new_role
    await db.commit()
    await db.refresh(user)
    return {"message": f"User promoted to {new_role}", "user": user}

#системные апи
@app.get("/admin/stats")
async def get_admin_stats(
        current_user: User = Depends(require_admin),
        db: Session = Depends(get_db)
):
    result = await db.execute(select(User))
    total_users = len(result.scalars().all())

    result = await db.execute(select(User).where(User.is_active == True))
    active_users = len(result.scalars().all())

    users_by_role = {}
    for role in UserRole:
        result = await db.execute(select(User).where(User.role == role))
        count = len(result.scalars().all())
        users_by_role[role] = count

    return {
        "total_users": total_users,
        "active_users": active_users,
        "users_by_role": users_by_role
    }

@app.get('/')
async def read_root():
    return {"message": "Auth API is running"}

@app.get("/protected")
async def protected_endpoint(current_user: User = Depends(require_user)):
    return {"message": f"Hello {current_user.username}", "role": current_user.role}

@app.get("/moderator-only")
async def moderator_endpoint(current_user: User = Depends(require_moderator)):
    return {"message": f"Moderator access granted", "user": current_user.username}

@app.get("/admin-only")
async def admin_endpoint(current_user: User = Depends(require_admin)):
    return {"message": f"Admin access granted", "user": current_user.username}

