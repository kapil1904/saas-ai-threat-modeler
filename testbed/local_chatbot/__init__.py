"""Local chatbot testbed: a small RAG + tools assistant with toggleable security controls.

It simulates the behaviours the threat engine reasons about (retrieval over mixed-trust
documents, ACL filtering, link rendering, tool execution, persistent memory) and writes a
JSONL audit log so generated verification probes can be checked locally.

All "external" destinations use the reserved ``.invalid`` TLD and all tools are simulated;
nothing ever leaves the machine except optional calls to a local Ollama server.
"""

__all__ = ["Chatbot", "TestbedConfig"]

from local_chatbot.bot import Chatbot
from local_chatbot.config import TestbedConfig
