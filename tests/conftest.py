import os


os.environ.setdefault("OPENAI_API_KEY", "test-openai-api-key")

pytest_plugins = ("pytest_asyncio.plugin",)
