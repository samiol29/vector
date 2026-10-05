//go:build race

package ingest_test

// raceOn scales stress tests down: the race detector slows frame replay by roughly 15x.
const raceOn = true
