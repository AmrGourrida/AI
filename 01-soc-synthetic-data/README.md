# Synthetic SOC data

Generates fake alerts, emails and logs for the other projects. All data is invented (IPs use the documentation range 203.0.113.x).

Run: `python generate_data.py` (fixed seed, same output every time)

Ground truth is in `data/labels.csv`. Some items include planted prompt-injection text on purpose, to test the agent later (`has_injection = 1`).
