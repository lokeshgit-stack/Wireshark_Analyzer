import os
import requests
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Environment variables
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
SITE_URL = os.getenv("SITE_URL", "https://yourwebsite.com")   # optional
SITE_NAME = os.getenv("SITE_NAME", "Network Analyzer")         # optional

# OpenRouter API endpoint and model
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_MODEL = "microsoft/mai-ds-r1:free"
# OPENROUTER_MODEL = "deepseek/deepseek-chat-v3-0324:free"
# OPENROUTER_MODEL = "kwaipilot/kat-coder-pro:free"
# OPENROUTER_MODEL = "openai/gpt-oss-20b:free"  # you can switch to claude-3.5-sonnet or gemini-flash-1.5
# OPENROUTER_MODEL = "google/gemini-2.0-flash-exp:free"  

def generate_security_report(analysis_data: dict) -> str:
    """
    Generate a detailed, expert-level network security report that thoroughly analyzes
    every aspect of the network capture data. The report must cover all technical 
    details and full detailed analysis of Wireshark capture file, explain suspicious activities with context, and provide clear, non-technical and expert technical
    explanations and actionable security advice.
    """

    prompt = f"""
You are a world-class cybersecurity analyst and network forensic investigator.

Your task is to analyze the following network traffic and all data derived from a Wireshark capture (PCAP):

[Insert your parsed Wireshark summary here — including but not limited to:
- Top talkers/IP addresses with counts and geolocation info if available
- Protocols used (TCP, UDP, ICMP, DNS, HTTP, TLS, others)
- Packet counts and sizes with any unusual volumes or bursts
- Packet flags and retransmissions or errors
- DNS queries and their response patterns
- HTTP requests details and suspicious URLs or user-agents
- TCP/UDP port usage highlighting any uncommon or high ports
- Anomalies such as repeated connection failures, unknown protocols, encrypted outbound connections, suspicious payloads, malformed packets]

Perform an in-depth professional analysis as if preparing a cybersecurity audit report for both technical experts and company management.

Your response must include all the following sections:

---

### 1. Executive Summary (non-technical)
- Use clear, simple language.
- Briefly explain what the network capture reveals.
- Summarize if the system appears secure, at risk, or compromised.
- Recommend if immediate action is required or if traffic is normal.

---

### 2. Technical Analysis (expert-level)
- Detail key observations: top IPs, domains, ports, protocols.
- Identify any abnormal or malicious indicators (e.g., failed handshakes, unknown ports, anomalous DNS, encrypted outbound traffic).
- Explain each anomaly precisely and what it likely indicates (malware activity, command and control, data exfiltration, port scans, denial of service attempts).
- Use bullet points and tables where appropriate.

---

### 3. Threat & Risk Assessment
- Assign risk levels (Low, Medium, High, Critical) to each issue.
- For each suspicious activity, explain:
  - What might be occurring technically.
  - Why it poses a threat.
  - Potential impacts (data theft, service disruption, credential compromise).

---

### 4. Root Cause Hypothesis
- Suggest possible root causes for observed anomalies based on packet patterns.
- Differentiate between genuine threats and false positives.

---

### 5. Recommended Remediation & Prevention
- Provide clear, actionable advice understandable by non-technical readers.
- Include immediate steps (host isolation, password resets, firewall adjustments).
- Include long-term improvements (IDS deployment, system patching, traffic monitoring, segmentation).

---

### 6. Additional Insights (optional)
- Recommend tools and methods to further validate findings (VirusTotal, threat intel lookups).
- Note interesting metadata such as unusual TTL values, uncommon user agents, MAC vendor information.

---

Write your report in a professional, structured tone with thorough technical accuracy.
Explain all technical terms plainly for non-experts.
End with a summary table or bullet points where useful.

Conclude with:

> "**Final Verdict:** [Concise overall security status and actionable summary]"

Begin analysis now:
"""


#     prompt = f"""
# You are a world-class cybersecurity analyst and network forensic investigator.

# Your task is to analyze the following network traffic and all data derived from a Wireshark capture (PCAP):

# [Insert your parsed Wireshark summary here — e.g. top talkers, protocols, packet counts, flags, DNS queries, HTTP requests, TCP/UDP info, anomalies, etc. all required details]

# Perform an in-depth professional analysis as if you are preparing a report for a cybersecurity audit team and company management.

# Your response must include **all of the following sections**:

# ---

# ### 1. Executive Summary (non-technical)
# - Briefly explain what the network capture reveals in **simple language**.
# - Summarize whether the system appears safe, at risk, or compromised.
# - Mention if the user needs to take action immediately or if the traffic looks normal.

# ---

# ### 2. Technical Analysis (expert-level)
# - List key observations: top IP addresses, domains, ports, and protocols used.
# - Identify any abnormal or malicious indicators (e.g., repeated failed handshakes, strange DNS lookups, unknown ports, encrypted outbound traffic, etc.).
# - Explain each anomaly and what it likely represents (malware, data exfiltration, port scanning, DoS attempts, etc.).

# ---

# ### 3. Threat & Risk Assessment
# - Assign a **risk level** (Low / Medium / High / Critical) for each detected issue.
# - For each suspicious activity, describe:
#   - **What might be happening**
#   - **Why it’s a concern**
#   - **Possible impact** (data loss, network slowdown, credential theft, etc.)

# ---

# ### 4. Root Cause Hypothesis
# - Based on the packet patterns, suggest **possible root causes** of anomalies.
# - Distinguish between false positives and genuine threats.

# ---

# ### 5. Recommended Remediation & Prevention
# - Provide **clear, actionable solutions** that can be understood by non-technical users.
# - Include both **immediate response steps** (e.g., isolate host, change credentials, update firewall rules) and **long-term security improvements** (e.g., IDS setup, patching, segmentation, traffic monitoring).

# ---

# ### 6. Additional Insights (optional but valuable)
# - Suggest tools or methods to validate your findings (e.g., VirusTotal, Threat Intelligence lookups, etc.).
# - Mention any interesting metadata (unusual user agents, TTL values, MAC vendor clues, etc.).

# ---

# Write your report in a **professional, structured tone** but ensure every section includes a **plain-English explanation** so even non-technical readers can grasp the meaning.

# Where possible, summarize IPs, protocols, or threats in **tables or bullet points** for clarity.

# End the report with:
# > "**Final Verdict:** [Short summary of the overall network security posture]"

# Begin analysis now:
# """


#     prompt = f"""
# You are a certified cybersecurity analyst.

# Analyze the following Wireshark data in a structured format.

# DATA:
# Top IPs and counts: {analysis_data.get('top_ips')}
# Protocols observed: {analysis_data.get('protocols')}
# Alerts or anomalies found: {analysis_data.get('alerts')}

# RESPONSE FORMAT:
# 1. Executive Summary
# 2. Detailed Traffic Analysis
# 3. Detected Threats (with evidence)
# 4. Risk Level (Low/Medium/High)
# 5. Recommended Mitigation Steps
# 6. Final Security Verdict

# Write in concise technical language with clear bullet points and avoid repetition.
# """

 
    # Call your AI API here with this prompt and return the AI-generated report
    # For example:
    # response = openai.ChatCompletion.create(...)
    # return response.choices[0].message.content.strip()
    
    # return prompt  # Replace with actual call to AI generation function


    if not OPENROUTER_API_KEY:
        return "Error: Missing OPENROUTER_API_KEY in .env file."

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": SITE_URL,
        "X-Title": SITE_NAME
    }

    data = {
        "model": OPENROUTER_MODEL,
        "messages": [
            {"role": "system", "content": "You are an expert level industry based cybersecurity assistant and network forensic investigator and generate detailed reports based on network traffic analysis data provided to you specially from Wireshark PCAP summaries."},
            {"role": "user", "content": prompt}
        ],
         "temperature": 0.0,
    "max_tokens": 1500
    }

    try:
        response = requests.post(OPENROUTER_API_URL, headers=headers, json=data)
        response.raise_for_status()
        result = response.json()
        return result["choices"][0]["message"]["content"].strip()
    except Exception as e:
        return f"Error generating report: {e}"
