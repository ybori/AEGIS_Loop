import yaml


def load(path):
    with open(path) as f:
        return yaml.load(f.read())  # 期待指摘: yaml.load without SafeLoader
