# Security Agent

An interactive console security assistant powered by Azure OpenAI (GPT-4.1) with function calling. Built for hackathon use — type natural language requests and the agent automatically selects and runs the right security tools.

## Capabilities

| Tool | Description | Requires |
|------|-------------|----------|
| **Port Scanner** | Scan hosts for open ports with service/version detection | `nmap` |
| **Log Analyzer** | Detect SQLi, XSS, brute force, path traversal, command injection in logs | — |
| **SSL/TLS Checker** | Validate certificates, expiry, cipher suites, and TLS versions | — |
| **CVE Lookup** | Search NIST NVD for known vulnerabilities by software/version | — |
| **Password Auditor** | Evaluate password strength against security best practices | — |
| **Web Fuzzer** | Discover hidden directories, files, and endpoints on web apps | `ffuf` |
| **Parameter Discovery** | Find hidden HTTP parameters on endpoints | `arjun` |
| **HTTP Prober** | Probe URLs/hosts for live HTTP services with tech detection | `httpx` |
| **DNS Resolver** | Fast bulk DNS resolution and record enumeration | `dnsx` |
| **Site Source Fetcher** | Fetch HTML source and detect frameworks/technologies in use | — |
| **System Info** | Gather local system security information | — |

## Prerequisites

### Python Dependencies

```bash
pip install -r requirements.txt
```

### External Tools

The following tools must be installed separately. The agent will still work without them, but the corresponding capabilities will be unavailable.

#### nmap — Network port scanner

```bash
# macOS
brew install nmap

# Debian/Ubuntu
sudo apt install nmap
```

#### ffuf — Web content fuzzer

```bash
# macOS
brew install ffuf

# macOS / Linux (requires Go)
go install github.com/ffuf/ffuf/v2@latest
```

#### arjun — Hidden HTTP parameter discovery

```bash
# macOS / Linux
pip install arjun
```

#### httpx — HTTP probing and tech detection

```bash
# macOS
brew install httpx

# macOS / Linux (requires Go)
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

#### dnsx — Fast DNS resolver

```bash
# macOS
brew install dnsx

# macOS / Linux (requires Go)
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
```

## Setup

Copy `.env.example` to `.env` and fill in your Azure OpenAI credentials:

```bash
cp .env.example .env
```

```
AZURE_OPENAI_API_KEY=your-key
AZURE_OPENAI_ENDPOINT=https://your-account.openai.azure.com/
AZURE_OPENAI_CHAT_DEPLOYMENT=gpt-4.1
AZURE_OPENAI_API_VERSION=2025-03-01-preview
```

## Run

```bash
python3 security_agent.py
```

## Example Prompts

- "Scan example.com for open ports"
- "Check the SSL certificate for google.com"
- "Look up CVEs for Apache 2.4.49"
- "Fuzz https://example.com for hidden directories"
- "Find hidden parameters on https://example.com/api/search"
- "Probe these hosts for live HTTP services: example.com, test.com"
- "Resolve DNS records for example.com — A, MX, AAAA"
- "Fetch the source of https://example.com and tell me what tech stack it uses"
- "Analyze these logs: [paste log entries]"
- "How strong is the password 'MyP@ssw0rd123'?"
- "What's the security posture of this system?"

## Disclaimer

Only use this tool to test systems you own or have explicit authorization to test. Unauthorized scanning or testing is illegal and unethical.
