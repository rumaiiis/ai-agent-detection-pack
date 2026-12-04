.PHONY: test lint validate clean

test:
	python -m pytest tests/ -v

validate:
	python analysis/generate_synthetic_data.py
	python analysis/analyse_command_timing.py

lint:
	flake8 analysis/ tests/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache .mypy_cache

docker:
	docker build -t rumaiiis/ai-agent-detection-pack .
