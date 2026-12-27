from django.contrib.syndication.views import Feed

from .models import Article


class ActualitesFeed(Feed):
    title = "Cyber Shield 253 : actualités"
    link = "/actualites/"
    description = "Veille, projets et guides de cybersécurité, depuis Djibouti."

    def items(self):
        return Article.objects.en_ligne()[:20]

    def item_title(self, item):
        return item.titre

    def item_description(self, item):
        return item.resume

    def item_pubdate(self, item):
        return item.date
