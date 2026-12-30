from django.conf import settings

from cybershield import __version__


def plateforme(request):
    return {"version": __version__, "whatsapp": settings.WHATSAPP, "email_equipe": settings.EMAIL_EQUIPE, "base_temporaire": settings.BASE_TEMPORAIRE, "cle_temporaire": settings.SECRET_KEY_TEMPORAIRE}
