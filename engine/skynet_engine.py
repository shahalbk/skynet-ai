# engine/skynet_engine.py

import ollama


class SkynetEngine:
    """
    Internal inference engine.
    The rest of the system must NEVER know which model is used.
    """

    def __init__(self):
        
        self._model_name = "skynet"

    def generate(self, messages: list[dict]) -> str:
        response = ollama.chat(
            model=self._model_name,
            messages=messages,
        )
        return response["message"]["content"]