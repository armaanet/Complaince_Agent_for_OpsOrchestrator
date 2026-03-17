from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import declarative_base
from datetime import datetime, timezone
from pydantic_settings import BaseSettings
import os


Base = declarative_base()


class AuditLog(Base):
    __tablename__ = "audit_log"
    id        = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    mr_iid    = Column(Integer, index=True, nullable=False)
    action    = Column(String, nullable=False)
    actor     = Column(String, default="compliance-agent", nullable=False)
    payload   = Column(JSON, nullable=True)


# Engine is created once at module level — reused across all requests
engine = create_async_engine(
    os.getenv("DATABASE_URL"),
    echo=False,
    pool_pre_ping=True,
)


async def init_db():
    """Create all tables on startup. Safe to call multiple times."""
    import asyncio
    for attempt in range(5):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            return
        except Exception:
            await asyncio.sleep(2)   # wait for postgres to be ready
    raise RuntimeError("Could not connect to PostgreSQL after 5 attempts")
