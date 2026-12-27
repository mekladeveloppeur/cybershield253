"""Point d'entree de production :  gunicorn cybershield.web.wsgi:application"""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "cybershield.web.settings")
application = get_wsgi_application()
