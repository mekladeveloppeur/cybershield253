from django.conf import settings

from cybershield import __version__


def plateforme(request):
    return {"version": __version__, "admin_url": f"/{settings.ADMIN_CHEMIN}/",
            "base_temporaire": settings.BASE_TEMPORAIRE, "cle_temporaire": settings.SECRET_KEY_TEMPORAIRE}
