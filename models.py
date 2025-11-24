from sqlalchemy import String, text, Boolean
from sql_enums import UserRole
from database import Base
from sqlalchemy.orm import Mapped, mapped_column

class User(Base):
    username: Mapped[str] = mapped_column(String, unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[UserRole] = mapped_column(
        default=UserRole.USER,
        server_default=text("'USER'")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class Token(Base):
    user_id: Mapped[int]
    token: Mapped[str] = mapped_column(String, unique=True, index=True, nullable=False)