.PHONY: up down restart logs build clean scan-now test smoke backup restore test-backup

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

# Stops the containers for the copy. The backup holds secrets, see README.md.
backup:
	@scripts/backup.sh backup

restore:
	@scripts/backup.sh restore "$(BACKUP)"

# Loses and restores a throwaway copy
test-backup:
	@scripts/test-backup.sh

clean:
	docker compose down -v
	docker rmi vib-scanner 2>/dev/null || true
