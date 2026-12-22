from pathlib import Path

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

DATABASE_PATH = Path(__file__).resolve().parents[3] / "rakshak_ai.db"
DATABASE_URL = f"sqlite+aiosqlite:///{DATABASE_PATH.as_posix()}"

engine = create_async_engine(
    DATABASE_URL,
    echo=False,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


async def init_db():
    # Import both models so SQLAlchemy registers both tables.
    from backend.app.database.models import AnalysisRecord, User

    async with engine.begin() as connection:
        # Create any tables that do not already exist.
        await connection.run_sync(Base.metadata.create_all)

        # Safely migrate an existing SQLite history table.
        result = await connection.exec_driver_sql(
            "PRAGMA table_info(analysis_history)"
        )

        existing_columns = {
            row[1] for row in result.fetchall()
        }

        if "user_id" not in existing_columns:
            await connection.exec_driver_sql(
                "ALTER TABLE analysis_history "
                "ADD COLUMN user_id VARCHAR(36)"
            )

        # Ensure the ownership lookup index exists, including on
        # databases where the history table existed before this update.
        await connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS "
            "ix_analysis_history_user_id "
            "ON analysis_history (user_id)"
        )