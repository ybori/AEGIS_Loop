import httpx
import yaml


class Loader:
    async def load_remote(self, url):
        text = httpx.get(url).text  # MARK:fa-httpx
        return self.parse(text)

    def parse(self, text):
        return yaml.load(text, Loader=yaml.FullLoader)  # MARK:fa-yaml

    def parse_safe(self, text):
        return yaml.load(text, Loader=yaml.SafeLoader)  # MARK:fa-yaml-safe
