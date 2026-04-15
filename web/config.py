import os


class Config:
    APP_NAME = os.environ.get("APP_NAME", "SentinelScan")
    APP_LOGIN_USERNAME = os.environ.get("APP_LOGIN_USERNAME", "admin")
    APP_LOGIN_PASSWORD = os.environ.get("APP_LOGIN_PASSWORD", "changeme123")
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-to-a-random-secret-key")
    ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "supersecretapikey123")
    ZAP_BASE_URL = os.environ.get("ZAP_BASE_URL", "http://zap:8080")
    COMPANY_NAME = os.environ.get("COMPANY_NAME", "Acme Corporation")
    TEAM_NAME = os.environ.get("TEAM_NAME", "DevSecOps Team")
    APPROVED_BY = os.environ.get("APPROVED_BY", "John Smith - Head of Security")
    DATABASE_PATH = os.environ.get("DATABASE_PATH", "/app/data/sentinelscan.db")
    LOGOS_DIR = "/app/logos"
    REPORTS_DIR = "/app/reports"
    SESSION_TIMEOUT = 3600
    ITEMS_PER_PAGE = 20
