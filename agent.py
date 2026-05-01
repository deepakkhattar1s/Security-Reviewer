"""AI Security Reviewer — Streamlit Chat UI with persistent sessions.

Usage:
    streamlit run agent.py

Features:
- SQLite-backed chat persistence (survives restarts)
- Full conversation context maintained per chat session
- Sidebar: browse, continue, rename, delete old conversations
- ZIP folder upload for IaC files
"""

from __future__ import annotations

import asyncio
import threading
import uuid
import zipfile
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

load_dotenv()

from app import chat_store

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AI Security Reviewer",
    page_icon="🛡️",
    layout="wide",
)

UPLOAD_DIR = Path(__file__).resolve().parent / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Agent with persistent event loop (singleton, lives across reruns)
# ---------------------------------------------------------------------------
class AgentRunner:
    """Manages the agent lifecycle with a dedicated event loop and per-chat sessions."""

    def __init__(self):
        self._agent = None
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        self._connected = False
        self._agent_sessions: dict[str, object] = {}  # chat_id -> AgentSession

    def _run_loop(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _ensure_agent(self):
        if self._agent is None:
            from app.agent import create_agent
            self._agent = create_agent()

    def _get_agent_session(self, chat_id: str):
        """Get or create an AgentSession for a given chat ID."""
        if chat_id not in self._agent_sessions:
            self._ensure_agent()
            self._agent_sessions[chat_id] = self._agent.create_session(
                session_id=chat_id
            )
        return self._agent_sessions[chat_id]

    def drop_session(self, chat_id: str):
        """Remove a cached agent session (e.g., when chat is deleted)."""
        self._agent_sessions.pop(chat_id, None)

    def run(self, chat_id: str, history: list[dict]) -> str:
        """Run the agent with full conversation history for context.

        Args:
            chat_id: The chat session ID for session continuity.
            history: Full list of {role, content} messages for context.
        """
        self._ensure_agent()

        async def _run():
            if not self._connected:
                await self._agent.__aenter__()
                self._connected = True

            session = self._get_agent_session(chat_id)

            # Build the messages list: all prior messages as context,
            # then the latest user message as the actual input
            from agent_framework import Message

            context_messages = []
            for msg in history[:-1]:
                context_messages.append(Message(msg["role"], [msg["content"]]))

            # The last message is what we're asking about now
            latest = history[-1]["content"]

            # Pass conversation history + new message using the session
            result = await self._agent.run(
                messages=context_messages + [Message("user", [latest])],
                session=session,
            )
            return str(result)

        future = asyncio.run_coroutine_threadsafe(_run(), self._loop)
        return future.result(timeout=300)  # 5 minute timeout


@st.cache_resource
def get_runner() -> AgentRunner:
    return AgentRunner()


# ---------------------------------------------------------------------------
# Session state bootstrap
# ---------------------------------------------------------------------------
if "active_session" not in st.session_state:
    sessions = chat_store.list_sessions()
    if sessions:
        st.session_state.active_session = sessions[0]["id"]
    else:
        st.session_state.active_session = chat_store.create_session()

if "uploaded_path" not in st.session_state:
    st.session_state.uploaded_path = None
if "trigger_review" not in st.session_state:
    st.session_state.trigger_review = False
if "last_upload_name" not in st.session_state:
    st.session_state.last_upload_name = None


def active_id() -> str:
    return st.session_state.active_session


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.title("🛡️ Security Reviewer")
    st.caption("IaC security analysis vs Azure Baselines")
    st.divider()

    # -- New Chat --
    if st.button("➕ New Chat", use_container_width=True):
        new_id = chat_store.create_session()
        st.session_state.active_session = new_id
        st.session_state.uploaded_path = None
        st.session_state.trigger_review = False
        st.session_state.last_upload_name = None
        st.rerun()

    # -- Session list --
    st.subheader("Conversations")
    all_sessions = chat_store.list_sessions()

    for sess in all_sessions:
        sid = sess["id"]
        is_active = sid == active_id()
        col1, col2 = st.columns([5, 1])

        with col1:
            label = f"{'▶ ' if is_active else ''}{sess['name']}"
            if st.button(label, key=f"sel_{sid}", use_container_width=True,
                         type="primary" if is_active else "secondary"):
                st.session_state.active_session = sid
                st.session_state.uploaded_path = None
                st.session_state.trigger_review = False
                st.session_state.last_upload_name = None
                st.rerun()

        with col2:
            if len(all_sessions) > 1:
                if st.button("🗑", key=f"del_{sid}"):
                    chat_store.delete_session(sid)
                    get_runner().drop_session(sid)
                    if st.session_state.active_session == sid:
                        remaining = chat_store.list_sessions()
                        st.session_state.active_session = (
                            remaining[0]["id"] if remaining
                            else chat_store.create_session()
                        )
                    st.rerun()

    st.divider()

    # -- File upload --
    st.subheader("📁 Upload IaC Folder")
    uploaded_file = st.file_uploader(
        "Upload a .zip of your Terraform/Bicep folder",
        type=["zip"],
        key=f"uploader_{active_id()}",
    )

    if uploaded_file is not None and st.session_state.last_upload_name != uploaded_file.name:
        st.session_state.last_upload_name = uploaded_file.name
        upload_id = str(uuid.uuid4())[:8]
        extract_dir = UPLOAD_DIR / upload_id
        zip_path = UPLOAD_DIR / f"{upload_id}.zip"

        zip_path.write_bytes(uploaded_file.read())
        try:
            safe = True
            with zipfile.ZipFile(zip_path, "r") as zf:
                safe = all(
                    not Path(m).is_absolute() and ".." not in Path(m).parts
                    for m in zf.namelist()
                )
                if safe:
                    zf.extractall(extract_dir)

            zip_path.unlink(missing_ok=True)

            if not safe:
                st.error("ZIP contains unsafe paths. Upload rejected.")
            else:
                items = list(extract_dir.iterdir())
                root = str(items[0]) if len(items) == 1 and items[0].is_dir() else str(extract_dir)

                tf = list(Path(root).rglob("*.tf"))
                bicep = list(Path(root).rglob("*.bicep"))

                st.success(f"✅ {len(tf)} .tf, {len(bicep)} .bicep files extracted")
                st.session_state.uploaded_path = root

                # Auto-name session
                sess_meta = chat_store.get_session(active_id())
                if sess_meta and sess_meta["name"] == "New Chat":
                    chat_store.rename_session(active_id(), uploaded_file.name.replace(".zip", ""))

        except zipfile.BadZipFile:
            st.error("Invalid ZIP file.")
            zip_path.unlink(missing_ok=True)

    if st.session_state.uploaded_path:
        st.info(f"📂 `{st.session_state.uploaded_path}`")
        if st.button("🔍 Start Security Review", use_container_width=True, type="primary"):
            st.session_state.trigger_review = True
            st.rerun()


# ---------------------------------------------------------------------------
# Main chat area
# ---------------------------------------------------------------------------
st.title("🛡️ AI Security Reviewer")

# Inject auto-review message if triggered
if st.session_state.trigger_review and st.session_state.uploaded_path:
    auto_msg = f"Scan and review the security of the IaC files in {st.session_state.uploaded_path}"
    chat_store.add_message(active_id(), "user", auto_msg)
    st.session_state.trigger_review = False
    st.session_state.uploaded_path = None

# Load and display messages from DB
messages = chat_store.get_messages(active_id())

for msg in messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

# Chat input
if prompt := st.chat_input("Ask about IaC security, or upload a ZIP in the sidebar..."):
    chat_store.add_message(active_id(), "user", prompt)
    with st.chat_message("user"):
        st.markdown(prompt)
    messages = chat_store.get_messages(active_id())

# Generate response if last message is from user
if messages and messages[-1]["role"] == "user":
    with st.chat_message("assistant"):
        with st.spinner("Analyzing..."):
            try:
                runner = get_runner()
                response_text = runner.run(active_id(), messages)
            except Exception as e:
                response_text = f"⚠️ Error: {e}"

            st.markdown(response_text)
            chat_store.add_message(active_id(), "assistant", response_text)

            # Auto-name from first user message
            sess_meta = chat_store.get_session(active_id())
            if sess_meta and sess_meta["name"] == "New Chat":
                first_msg = messages[0]["content"]
                chat_store.rename_session(
                    active_id(),
                    first_msg[:30] + ("..." if len(first_msg) > 30 else ""),
                )
