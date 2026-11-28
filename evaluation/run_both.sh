#!/usr/bin/env bash
# Run the benchmark against Kimi (Nebius) and DeepSeek at thresholds 0.4 and 0.6, then compare.
# Keys come from exported shell variables you set yourself (never arguments, never written to disk):
#   read -rs -p "Nebius key: " NEBIUS_KEY; echo
#   read -rs -p "DeepSeek key: " DEEPSEEK_KEY; echo
#   export NEBIUS_KEY DEEPSEEK_KEY
#   bash evaluation/run_both.sh
set -u
: "${NEBIUS_KEY:?set and export NEBIUS_KEY first}" "${DEEPSEEK_KEY:?set and export DEEPSEEK_KEY first}"
NEBIUS_HOST="${NEBIUS_HOST:-api.tokenfactory.us-north1.nebius.com}"
KIMI_MODEL="${KIMI_MODEL:-moonshotai/Kimi-K3.1-Pro}"
DELAY="${DELAY:-2}"
TIMEOUT="${TIMEOUT:-30}"
mkdir -p results

for T in 0.4 0.6; do
  S="t${T/./}"
  RAG_ABSTAIN_LLM_KEY="$NEBIUS_KEY" python -m evaluation.benchmark llm --label "kimi_$S" --threshold "$T" \
    --model "$KIMI_MODEL" --base-url "https://$NEBIUS_HOST/v1" --allowed-hosts "$NEBIUS_HOST" \
    --delay "$DELAY" --timeout "$TIMEOUT" > "results/kimi_${S}_log.txt" 2>&1 &
  RAG_ABSTAIN_LLM_KEY="$DEEPSEEK_KEY" python -m evaluation.benchmark llm --label "deepseek_$S" --threshold "$T" \
    --model deepseek-chat --base-url https://api.deepseek.com \
    --delay "$DELAY" --timeout "$TIMEOUT" > "results/deepseek_${S}_log.txt" 2>&1 &
  wait
  echo "=== threshold $T ==="
  python -m evaluation.compare "results/kimi_$S.json" "results/deepseek_$S.json"
done
