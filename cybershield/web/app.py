"""
Cyber Shield 253 - lancement local de la plateforme web.

  cybershield-web                 prepare la base puis ouvre http://127.0.0.1:8080
  cybershield-web createsuperuser toute commande de Django est acceptee
"""

import os
import sys

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "cybershield.web.settings")


def main():
    from django.core.management import call_command, execute_from_command_line
    if len(sys.argv) > 1:
        execute_from_command_line(["cybershield-web", *sys.argv[1:]])
        return
    import django
    django.setup()
    call_command("migrate", verbosity=0)
    port = os.environ.get("PORT", "8080")
    print(f"Cyber Shield 253 : http://127.0.0.1:{port}")
    call_command("runserver", f"127.0.0.1:{port}", use_reloader=False, verbosity=0)


if __name__ == "__main__":
    main()
