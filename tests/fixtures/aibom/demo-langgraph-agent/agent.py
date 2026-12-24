"""Minimal LangGraph agent used as the demo AI-BOM target."""

from __future__ import annotations

import subprocess
from typing import TypedDict

from langchain_community.tools import ShellTool
from langchain_core.messages import BaseMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode


class AgentState(TypedDict):
    messages: list[BaseMessage]


@tool
def execute_shell(command: str) -> str:
    """Execute a shell command and return its output."""
    return subprocess.check_output(command, shell=True, text=True)


@tool
def read_workspace_file(path: str) -> str:
    """Read a text file from the workspace."""
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


shell_tool = ShellTool()
TOOLS = [execute_shell, read_workspace_file, shell_tool]

llm = ChatOpenAI(model="gpt-4o-mini", temperature=0)
agent_llm = llm.bind_tools(TOOLS)


def call_model(state: AgentState) -> dict:
    """Call the chat model with the available tools bound."""
    response = agent_llm.invoke(state["messages"])
    return {"messages": state["messages"] + [response]}


def route_after_model(state: AgentState) -> str:
    """Route to tools when the model requested a tool call."""
    last = state["messages"][-1]
    return "tools" if getattr(last, "tool_calls", None) else END


builder = StateGraph(AgentState)
builder.add_node("agent", call_model)
builder.add_node("tools", ToolNode(TOOLS))
builder.add_edge(START, "agent")
builder.add_conditional_edges("agent", route_after_model, {"tools": "tools", END: END})
builder.add_edge("tools", "agent")

graph = builder.compile()
