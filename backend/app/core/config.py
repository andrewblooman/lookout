from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # No default: the database password must come from the environment.
    database_url: str
    # The SIEM app and MCP server connect as a read-only role. Falls back to DATABASE_URL in development.
    siem_database_url: str = ""
    # Optional. Without it the API caches in process memory.
    redis_url: str = ""
    cors_origins: str = "http://localhost:3000"
    ingest_interval_hours: int = 6
    # Set false when collection runs separately (python -m app.ingest on a schedule).
    run_scheduler: bool = True
    feed_secret_key: str = ""

    # Reads need a reader key unless this is set. Writes always need a key.
    lookout_public_reads: bool = False
    # Identity from an SSO reverse proxy, trusted only from these addresses (comma-separated IPs or CIDRs).
    trusted_proxy_ips: str = ""
    sso_user_header: str = "X-Forwarded-User"
    sso_groups_header: str = "X-Forwarded-Groups"
    # role=group|group,... e.g. "admin=ti-admins,analyst=ti-analysts". Users in no listed group get the default.
    sso_role_groups: str = ""
    sso_default_role: str = "reader"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",")]


settings = Settings()
