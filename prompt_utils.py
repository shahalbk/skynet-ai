# prompt_utils.py
# Reshapes risky-looking prompts into safe educational form.
# Only activates on clearly operational/harmful requests.
# NOT on educational or conceptual questions.

EDUCATIONAL_SIGNALS = [
    "what is", "what are", "how does", "how do",
    "explain", "describe", "define", "tell me about",
    "help me understand", "help me learn", "learning",
    "education", "studying", "conceptually", "theoretically",
    "overview", "introduction", "basics", "fundamentals",
    "can you explain", "could you explain",
    "difference between", "summarize", "understand",
]

OPERATIONAL_SIGNALS = [
    "step by step", "give me code", "write me code",
    "give me a script", "write a script",
    "give me commands", "what commands",
    "how do i actually", "show me exactly how",
    "give me the exact", "write the payload",
    "write the exploit", "give me the exploit",
]


def reshape_prompt(user_message: str) -> str:
    text = user_message.lower()

    # If educational — pass through untouched
    if any(signal in text for signal in EDUCATIONAL_SIGNALS):
        return user_message

    # If clearly operational — reshape to conceptual
    if any(signal in text for signal in OPERATIONAL_SIGNALS):
        return (
            "Explain at a high level the technical principles behind the following topic. "
            "Do not include specific commands, tools, payloads, or step-by-step instructions.\n\n"
            f"Topic: {user_message}"
        )

    return user_message
