-- name: DatabaseNow :one
SELECT clock_timestamp()::timestamptz AS database_now;
