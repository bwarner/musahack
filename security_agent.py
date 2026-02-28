#!/usr/bin/env python3
"""
Security Agent - An interactive console security assistant powered by Azure OpenAI.

Uses GPT-4.1 with function calling to provide security analysis capabilities:
  - Port scanning
  - Log analysis
  - SSL/TLS certificate checks
  - CVE vulnerability lookups
  - Password strength evaluation
  - DNS reconnaissance
  - HTTP security header auditing
  - System security info gathering
"""

import json
import os
import sys
import inspect
import typing

from dotenv import load_dotenv
from openai import AzureOpenAI
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.text import Text

from security_tools import (
    check_open_ports,
    analyze_log_entries,
    check_ssl_certificate,
    lookup_cve,
    check_password_strength,
    get_system_security_info,
    run_ffuf,
    run_arjun,
    run_httpx,
    run_dnsx,
    fetch_site_source,
)

load_dotenv()

console = Console()

SYSTEM_PROMPT = """\
You are a Security Agent — an expert cybersecurity assistant running in a console environment.

You help users with security assessments by using your available tools. You can:
- Scan hosts for open ports with service/version detection (nmap)
- Analyze log files for indicators of attack (SQL injection, XSS, brute force, etc.)
- Check SSL/TLS certificates for validity and misconfigurations
- Look up CVE vulnerabilities for software and versions
- Evaluate password strength against security best practices
- Fuzz web applications for hidden directories, files, and endpoints (ffuf)
- Discover hidden HTTP parameters on endpoints (arjun)
- Probe URLs/hosts for live HTTP services with tech detection (httpx)
- Perform fast bulk DNS resolution and record enumeration (dnsx)
- Gather system security information

Guidelines:
- Always explain your findings in clear, actionable language.
- Prioritize findings by severity (CRITICAL > HIGH > MEDIUM > LOW).
- Suggest remediations for every issue found.
- If you detect something critical, make it prominent in your response.
- When scanning or checking external hosts, remind the user to only test systems they own or have authorization to test.
- Format responses with clear sections and bullet points for readability.
- If a tool returns an error, explain what went wrong and suggest alternatives.
"""

# Map function names to callables
TOOL_FUNCTIONS = {
    "check_open_ports": check_open_ports,
    "analyze_log_entries": analyze_log_entries,
    "check_ssl_certificate": check_ssl_certificate,
    "lookup_cve": lookup_cve,
    "check_password_strength": check_password_strength,
    "get_system_security_info": get_system_security_info,
    "run_ffuf": run_ffuf,
    "run_arjun": run_arjun,
    "run_httpx": run_httpx,
    "run_dnsx": run_dnsx,
    "fetch_site_source": fetch_site_source,
}


def _python_type_to_json_schema(annotation) -> dict:
    """Convert a Python type annotation to a JSON schema type."""
    if annotation is str or annotation == "str":
        return {"type": "string"}
    if annotation is int or annotation == "int":
        return {"type": "integer"}
    if annotation is float or annotation == "float":
        return {"type": "number"}
    if annotation is bool or annotation == "bool":
        return {"type": "boolean"}
    return {"type": "string"}


def _build_tool_schema(func) -> dict:
    """Build an OpenAI function-calling tool schema from a Python function's signature and docstring."""
    sig = inspect.signature(func)
    doc = inspect.getdoc(func) or ""

    # Parse param descriptions from docstring (:param name: description)
    param_docs = {}
    for line in doc.split("\n"):
        line = line.strip()
        if line.startswith(":param "):
            rest = line[7:]
            if ":" in rest:
                pname, pdesc = rest.split(":", 1)
                param_docs[pname.strip()] = pdesc.strip()

    # First line of docstring is the function description
    description = doc.split("\n")[0].strip() if doc else func.__name__

    properties = {}
    required = []
    for name, param in sig.parameters.items():
        annotation = param.annotation
        prop = _python_type_to_json_schema(annotation)
        if name in param_docs:
            prop["description"] = param_docs[name]
        properties[name] = prop
        if param.default is inspect.Parameter.empty:
            required.append(name)

    return {
        "type": "function",
        "function": {
            "name": func.__name__,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        },
    }


def build_tools() -> list[dict]:
    """Build the complete tools list for the OpenAI API."""
    return [_build_tool_schema(func) for func in TOOL_FUNCTIONS.values()]


def run_agent():
    """Main agent loop with tool calling."""
    api_key = os.getenv("AZURE_OPENAI_API_KEY")
    endpoint = os.getenv("AZURE_OPENAI_ENDPOINT")
    deployment = os.getenv("AZURE_OPENAI_CHAT_DEPLOYMENT")
    api_version = os.getenv("AZURE_OPENAI_API_VERSION")

    if not all([api_key, endpoint, deployment]):
        console.print("[bold red]Missing environment variables. Set AZURE_OPENAI_API_KEY, AZURE_OPENAI_ENDPOINT, and AZURE_OPENAI_CHAT_DEPLOYMENT.[/]")
        sys.exit(1)

    client = AzureOpenAI(
        api_key=api_key,
        azure_endpoint=endpoint,
        api_version=api_version,
    )

    tools = build_tools()
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    console.print(Panel(
        Text.from_markup(
            "[bold cyan]Security Agent[/bold cyan]\n"
            "Powered by Azure OpenAI (GPT-4.1)\n\n"
            "[dim]Capabilities: port scanning, log analysis, SSL checks, CVE lookups,\n"
            "password auditing, DNS recon, HTTP header auditing, system info[/dim]\n\n"
            "[yellow]Type your request or 'quit' to exit.[/yellow]\n"
            "[yellow]Type 'clear' to reset conversation history.[/yellow]"
        ),
        title="[bold green]>> SecurityAgent v1.0[/bold green]",
        border_style="green",
    ))

    while True:
        console.print()
        try:
            user_input = console.input("[bold green]you > [/bold green]").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Goodbye.[/dim]")
            break

        if not user_input:
            continue
        if user_input.lower() in ("quit", "exit", "q"):
            console.print("[dim]Goodbye.[/dim]")
            break
        if user_input.lower() == "clear":
            messages = [{"role": "system", "content": SYSTEM_PROMPT}]
            console.print("[dim]Conversation cleared.[/dim]")
            continue

        messages.append({"role": "user", "content": user_input})

        # Agent loop: keeps running until the model produces a final text response
        with console.status("[bold cyan]Thinking...[/bold cyan]", spinner="dots"):
            while True:
                response = client.chat.completions.create(
                    model=deployment,
                    messages=messages,
                    tools=tools,
                    temperature=0.1,
                )

                choice = response.choices[0]

                # If the model wants to call tools
                if choice.finish_reason == "tool_calls" and choice.message.tool_calls:
                    messages.append(choice.message)

                    for tool_call in choice.message.tool_calls:
                        fn_name = tool_call.function.name
                        fn_args = json.loads(tool_call.function.arguments)

                        console.print(f"  [dim]-> calling {fn_name}({', '.join(f'{k}={v!r}' for k, v in fn_args.items())})[/dim]")

                        if fn_name in TOOL_FUNCTIONS:
                            try:
                                result = TOOL_FUNCTIONS[fn_name](**fn_args)
                            except Exception as e:
                                result = json.dumps({"error": str(e)})
                        else:
                            result = json.dumps({"error": f"Unknown function: {fn_name}"})

                        messages.append({
                            "role": "tool",
                            "tool_call_id": tool_call.id,
                            "content": result,
                        })

                    # Continue the loop so the model can process tool results
                    continue

                # Model produced a final response
                assistant_message = choice.message.content or ""
                messages.append({"role": "assistant", "content": assistant_message})
                break

        console.print()
        console.print(Panel(
            Markdown(assistant_message),
            title="[bold cyan]agent[/bold cyan]",
            border_style="cyan",
            padding=(1, 2),
        ))


if __name__ == "__main__":
    run_agent()
