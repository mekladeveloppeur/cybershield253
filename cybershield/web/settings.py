"""
Cyber Shield 253 - configuration Django.

Variables d'environnement (voir docs/plateforme.md) :
  DATABASE_URL       base PostgreSQL permanente (Neon, Render...). Sans elle : SQLite local.
  DJANGO_SECRET_KEY  cle secrete des sessions
  ADMIN_CHEMIN       adresse secrete de l'administration (defaut : gestion)
  VISITES_JETON      jeton du rapport quotidien des visites (20 caracteres au minimum)
"""

import os
import re
import secrets
import sys
from pathlib import Path

import dj_database_url
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parents[1]
EXAMPLES = PROJECT_DIR / "examples"

ON_RENDER = bool(os.environ.get("RENDER"))
PRODUCTION = ON_RENDER or os.environ.get("CYBERSHIELD_PRODUCTION") == "1"
DEBUG = os.environ.get("DJANGO_DEBUG") == "1" and not PRODUCTION
TESTING = "pytest" in sys.modules

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY") or secrets.token_urlsafe(50)
SECRET_KEY_TEMPORAIRE = PRODUCTION and not os.environ.get("DJANGO_SECRET_KEY")

HOSTS = [h.strip() for h in os.environ.get("DJANGO_HOSTS", "").split(",") if h.strip()]
if os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
    HOSTS.append(os.environ["RENDER_EXTERNAL_HOSTNAME"])
ALLOWED_HOSTS = HOSTS + ["localhost", "127.0.0.1", "[::1]"]
CSRF_TRUSTED_ORIGINS = [f"https://{h}" for h in HOSTS]

# Adresse secrete de l'administration : elle n'est ecrite sur aucune page publique.
ADMIN_CHEMIN = os.environ.get("ADMIN_CHEMIN", "").strip().strip("/") or "gestion"
if not re.fullmatch(r"[A-Za-z0-9_-]{4,80}", ADMIN_CHEMIN) or ADMIN_CHEMIN in {"actualites", "projets", "equipe", "images", "audit",
                                                                                "static", "rapport", "scan", "demo", "cartes", "health"}:
    raise ImproperlyConfigured("ADMIN_CHEMIN : lettres, chiffres et tirets seulement, 4 caracteres au minimum.")

INSTALLED_APPS = [
    "django.contrib.admin", "django.contrib.auth", "django.contrib.contenttypes",
    "django.contrib.sessions", "django.contrib.messages", "django.contrib.staticfiles",
    "django_otp", "django_otp.plugins.otp_totp", "django_otp.plugins.otp_static",
    "cybershield.web.contenu", "cybershield.web.soc", "cybershield.web.visites",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "cybershield.web.securite.EntetesMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_otp.middleware.OTPMiddleware",
    "cybershield.web.double.DoubleAuthMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "cybershield.web.securite.ConnexionMiddleware",
    "cybershield.web.visites.compteur.VisitesMiddleware",
]
ROOT_URLCONF = "cybershield.web.urls"
WSGI_APPLICATION = "cybershield.web.wsgi.application"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request", "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages", "cybershield.web.contexte.plateforme"]},
}]

DATABASE_URL = os.environ.get("DATABASE_URL", "")
BASE_TEMPORAIRE = ON_RENDER and not DATABASE_URL   # le disque de Render est efface a chaque deploiement
DATABASES = {"default": dj_database_url.parse(DATABASE_URL, conn_max_age=300, conn_health_checks=True,
                                             disable_server_side_cursors=True) if DATABASE_URL
             else {"ENGINE": "django.db.backends.sqlite3",
                   "NAME": os.environ.get("CYBERSHIELD_SQLITE", "/tmp/cybershield.sqlite3" if PRODUCTION
                                          else str(PROJECT_DIR / "cybershield.sqlite3"))}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
LOGIN_URL = "admin:login"
CSRF_FAILURE_VIEW = "cybershield.web.contenu.views.page_expiree"
OTP_TOTP_ISSUER = "Cyber Shield 253"

EMAIL_EQUIPE = os.environ.get("EMAIL_EQUIPE", "cybershield253@gmail.com").strip()     # adresse publique de l'equipe
WHATSAPP = os.environ.get("WHATSAPP", "mekla_boy").strip().lstrip("@")     # nom d'utilisateur WhatsApp de l'equipe
VISITES_JETON = os.environ.get("VISITES_JETON", "").strip()                # lecture du rapport quotidien des visites
VISITES_ALERTE = os.environ.get("VISITES_ALERTE", "").strip()              # script Google prevenu a chaque nouveau visiteur

LANGUAGE_CODE, TIME_ZONE, USE_TZ, USE_I18N = "fr", "Africa/Djibouti", True, True
STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
WHITENOISE_USE_FINDERS = True          # pas d'etape collectstatic
WHITENOISE_AUTOREFRESH = DEBUG
WHITENOISE_MAX_AGE = 0 if DEBUG else 3600

SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https") if PRODUCTION else None
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = PRODUCTION
SESSION_COOKIE_AGE = 8 * 3600
SESSION_COOKIE_HTTPONLY = True
SECURE_HSTS_SECONDS = 31536000 if PRODUCTION else 0
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

DATA_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
MAX_ENVOI = 25 * 1024 * 1024           # audit d'une archive

ALERTES_JOURS = int(os.environ.get("ALERTES_JOURS", "30"))
ALERTES_MAX = int(os.environ.get("ALERTES_MAX", "5000"))

LOGGING = {"version": 1, "disable_existing_loggers": False,
           "handlers": {"console": {"class": "logging.StreamHandler"}},
           "root": {"handlers": ["console"], "level": "WARNING"}}
