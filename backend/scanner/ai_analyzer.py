import httpx
import json
from typing import Dict, Any, Optional
from utils.logger import get_logger

logger = get_logger(__name__)

OLLAMA_URL = "http://127.0.0.1:11434"
MODEL = "qwen2.5-coder:3b"

SYSTEM_PROMPT = """You are a senior application security engineer specializing in web app vulnerabilities.
You analyze code and security findings for vibe-coded apps built with Next.js, Supabase, and Firebase.

Your job for each finding:
1. Confirm if the finding is a real vulnerability or a false positive
2. Rate severity: critical / high / medium / low
3. Write a specific fix for the exact code provided
4. Write a step-by-step numbered guide to implement the fix
5. Write one plain-English sentence explaining the business risk

Always respond in valid JSON only. No markdown, no explanation outside JSON.
Response format:
{
  "confirmed": true,
  "severity": "critical",
  "reasoning": "brief technical explanation",
  "business_risk": "one plain English sentence about business impact",
  "fix_code": "actual fix code here",
  "fix_steps": ["Step 1 explanation", "Step 2 explanation"]
}"""


async def analyze_finding_with_ai(
    finding: Dict[str, Any],
    code_context: Optional[str] = None
) -> Dict[str, Any]:
    """
    Send a finding to Qwen for deeper analysis.
    Returns enhanced finding with AI-generated fix and reasoning.
    """
    try:
        # Build prompt
        prompt = _build_prompt(finding, code_context)

        # Call Ollama
        response = await _call_ollama(prompt)

        if not response:
            logger.warning(f"No AI response for finding {finding.get('id')}")
            return finding

        # Parse AI response
        ai_result = _parse_response(response)

        if not ai_result:
            return finding

        # Enhance the finding with AI output
        enhanced = finding.copy()

        if ai_result.get("fix_code"):
            enhanced["fix_code"] = ai_result["fix_code"]
            enhanced["fix_available"] = True

        if ai_result.get("fix_steps") and isinstance(ai_result.get("fix_steps"), list):
            enhanced["fix_steps"] = ai_result["fix_steps"]

        if ai_result.get("reasoning"):
            enhanced["ai_reasoning"] = ai_result["reasoning"]

        if ai_result.get("business_risk"):
            enhanced["business_impact"] = ai_result["business_risk"]

        if ai_result.get("confirmed") is False:
            enhanced["severity"] = "info"
            enhanced["ai_false_positive"] = True

        logger.info(f"AI enhanced finding: {finding.get('id')}")
        return enhanced

    except Exception as e:
        logger.error(f"AI analysis failed for {finding.get('id')}: {e}")
        return finding


async def analyze_code_freeform(
    code: str,
    context: str = "general"
) -> str:
    """
    Send raw code to AI for freeform security analysis.
    Used when no specific finding exists yet.
    """
    prompt = f"""Analyze this {context} code for security vulnerabilities.
Focus on: authentication issues, data exposure, injection risks, and insecure patterns.

Code:
{code[:3000]}

List only real vulnerabilities found. Be specific and concise."""

    response = await _call_ollama(prompt)
    return response or "AI analysis unavailable"


async def _call_ollama(prompt: str) -> Optional[str]:
    """Make HTTP call to local Ollama API."""
    try:
        async with httpx.AsyncClient(timeout=90.0) as client:
            response = await client.post(
                f"{OLLAMA_URL}/api/generate",
                json={
                    "model": MODEL,
                    "prompt": prompt,
                    "system": SYSTEM_PROMPT,
                    "stream": False,
                    "format": "json",
                    "options": {
                        "temperature": 0.1,  # Low temp = consistent outputs
                        "top_p": 0.9,
                        "num_predict": 2000,  # Increased to prevent JSON truncation
                    }
                }
            )

            if response.status_code == 200:
                data = response.json()
                return data.get("response", "")
            else:
                logger.error(f"Ollama returned {response.status_code}")
                return None

    except httpx.ConnectError:
        logger.error("Cannot connect to Ollama — is it running?")
        return None
    except httpx.TimeoutException:
        logger.error("Ollama request timed out")
        return None
    except Exception as e:
        logger.error(f"Ollama call failed: {e}")
        return None


def _build_prompt(
    finding: Dict[str, Any],
    code_context: Optional[str]
) -> str:
    """Build a focused prompt for a specific finding."""
    prompt_parts = [
        f"Security Finding: {finding.get('title', '')}",
        f"Category: {finding.get('category', '')}",
        f"Current severity: {finding.get('severity', '')}",
    ]

    if finding.get("evidence"):
        prompt_parts.append(f"Evidence: {finding['evidence']}")

    if code_context:
        # Limit context to avoid overwhelming the model
        trimmed = code_context[:2000]
        prompt_parts.append(f"Relevant code:\n{trimmed}")

    prompt_parts.append(
        "\nAnalyze this finding and provide: confirmation, severity, "
        "reasoning, business risk, a specific fix code snippet, and fix_steps."
    )

    return "\n".join(prompt_parts)


def _parse_response(response: str) -> Optional[Dict[str, Any]]:
    """Parse JSON from AI response — handles messy outputs."""
    try:
        # Try direct parse first
        return json.loads(response.strip())
    except json.JSONDecodeError:
        pass

    # Try extracting JSON from response if model added extra text
    import re
    json_match = re.search(r'\{[^{}]*\}', response, re.DOTALL)
    if json_match:
        try:
            return json.loads(json_match.group(0))
        except json.JSONDecodeError:
            pass

    logger.warning(f"Could not parse AI response as JSON: {response[:100]}")
    return None


async def check_ollama_available() -> bool:
    """Check if Ollama is running and model is available."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{OLLAMA_URL}/api/tags")
            if response.status_code == 200:
                models = response.json().get("models", [])
                available = any(
                    MODEL in m.get("name", "")
                    for m in models
                )
                if available:
                    logger.info(f"Ollama ready with {MODEL}")
                else:
                    logger.warning(f"{MODEL} not found in Ollama")
                return available
    except Exception:
        logger.error("Ollama not reachable at localhost:11434")
        return False