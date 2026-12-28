.PHONY: up down restart logs build clean scan-now test smoke

up:
	docker compose up -d

down:
	docker compose down

restart:
	docker compose restart

build:
	docker compose build --no-cache

logs:
	docker compose logs -f

test:
	python -m unittest discover -s scanner/tests -v

# Real scan of one image in a throwaway stack. Needs the normal stack to be down.
smoke:
	./scripts/smoke-test.sh

scan-now:
	docker exec vib-scanner python /app/scanner.py --once

clean:
	docker compose down -v
	docker rmi vib-scanner 2>/dev/null || true
