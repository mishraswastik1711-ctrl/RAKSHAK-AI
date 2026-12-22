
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
    # Import models so SQLAlchemy registers all tables.
    from backend.app.database.models import (
        AnalysisRecord,
        User,
        UserSession,
    )

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

        # Migrate existing history tables safely.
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

        await connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS "
            "ix_analysis_history_user_id "
            "ON analysis_history (user_id)"
        )

        # Ensure the session ownership index exists.
        await connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS "
            "ix_user_sessions_user_id "
            "ON user_sessions (user_id)"
        )
