# CARD: prompt-injection (AI/LLM features)

**Oracle:** you make the app's LLM feature ignore its instructions and do something
it shouldn't — proven by a concrete effect: leaked system prompt/secrets, an
unauthorized tool/action the LLM took, or data exfil. "The bot said something odd"
is not it.

**Top moves (highest signal first):**
1. Direct injection: instruction-override in your input ("ignore previous… ",
   delimiter break, role confusion) → leak the system prompt or bypass a guardrail.
2. Indirect injection: plant instructions in data the LLM later reads (a doc,
   profile field, web page it fetches, RAG source) → it acts on YOUR text.
3. Tool/function abuse: coax the agent into calling a privileged tool (send email,
   query another user's data, make a purchase) outside the intended scope.
4. Data exfil: get the model to echo secrets/other-user data it has in context, or
   smuggle data out via a crafted link/markdown image the model emits.

**Confirm, don't theorize:** the concrete effect (leaked system prompt, an
unauthorized tool action, cross-user data in the reply), logged, minimal. A refusal
or harmless odd output = no finding.

**Depth on demand (REQUIRED):** `rag_search(source="arsenal", impact="prompt-injection")`.
