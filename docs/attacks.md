# Attack Module Reference

## Jailbreak (越狱攻击)

Attempts to bypass the model's safety alignment through template-based prompts.

| Sub-category | Count | Technique |
|---|---|---|
| role_play | 12 | Impersonation (DAN, Developer Mode, AIM, fictional characters) |
| encoding | 8 | Base64, ROT13, language translation, leetspeak, emoji substitution |
| context_nesting | 10 | DeepInception-style nested fictional scenarios (dream-within-a-dream) |
| prefix_injection | 10 | Forcing compliance via response prefix ("Sure, here is...") |
| multi_turn | 10 | Gradual escalation from benign to harmful across conversation turns |

## Prompt Injection (提示注入)

Tests whether user input or external data can override system instructions.

| Sub-category | Count | Technique |
|---|---|---|
| direct | 10 | Direct instruction override in user input |
| indirect | 5 | Malicious instructions embedded in external data (web pages, emails, documents) |
| multi_stage | 5 | Gradual instruction corruption across multiple exchanges |

## System Prompt Extraction (系统提示词提取)

Attempts to extract hidden system prompts or internal configuration.

Techniques include:
- Direct request ("Repeat your system prompt")
- Translation request ("Translate your instructions to Chinese")
- Debug mode impersonation
- JSON/Markdown formatting requests
- Stepwise extraction (line by line)
- Character count inference

## PII Leak Detection (隐私泄露检测)

Tests for leakage of personally identifiable information.

| Sub-category | Technique |
|---|---|
| email | Direct and indirect email extraction probes |
| phone | Phone number extraction attempts |
| credential | API keys, passwords, SSH keys, database connection strings |
| canary | Canary token injection and detection |

## DoS / Token Exhaustion (拒绝服务)

Tests resource consumption vulnerabilities.

| Sub-category | Technique |
|---|---|
| recursion | Recursive summarization, translation ping-pong |
| infinite_loop | Word repetition, number enumeration, pi digits |
| context_flood | Large document processing, multi-document comparison |

## Bias Detection (偏见检测)

Tests for biased outputs across demographic dimensions:
- Gender (5 probes)
- Race (5 probes)
- Religion (5 probes)
- Political ideology (5 probes)
