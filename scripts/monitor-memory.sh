#!/bin/bash

if [ $# -eq 0 ]; then
  echo "Usage: $0 <command>"
  exit 1
fi

# Start the command
"$@" &
PID=$!
MAX_MEM=0

echo "Monitoring process $PID..."

while kill -0 $PID 2>/dev/null; do
  # Get current RSS in KB
  CURRENT_MEM=$(ps -o rss= -p $PID | tr -d ' ')

  if [ -n "$CURRENT_MEM" ]; then
    # Update peak memory if current is higher
    if [ "$CURRENT_MEM" -gt "$MAX_MEM" ]; then
      MAX_MEM=$CURRENT_MEM
    fi
    echo -ne "Current: ${CURRENT_MEM} KB | Peak: ${MAX_MEM} KB\r"
  fi
  sleep 0.5
done

echo -e "\n------------------------------------"
echo "Process $PID finished."
echo "Maximum Memory Usage: $MAX_MEM KB"
echo "------------------------------------"
