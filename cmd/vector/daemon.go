package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/daemon"
	"github.com/samiol29/vector/internal/version"
)

func init() {
	register(command{"daemon", "run the Vector daemon (config: $VECTOR_CONFIG or <home>/config.toml)", func(_ []string, _, stderr io.Writer) int {
		rt, err := config.ParseRuntime(os.Getenv)
		if err != nil {
			fmt.Fprintln(stderr, "vector:", err)
			return 2
		}
		level := slog.LevelInfo
		switch rt.LogLevel {
		case "debug":
			level = slog.LevelDebug
		case "warn":
			level = slog.LevelWarn
		}
		log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
		d, err := daemon.New(daemon.Options{Env: os.Getenv, Version: version.String(), Logger: log})
		if err != nil {
			fmt.Fprintln(stderr, "vector:", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		if err := d.Run(ctx); err != nil {
			fmt.Fprintln(stderr, "vector:", err)
			return 1
		}
		return 0
	}})
}
