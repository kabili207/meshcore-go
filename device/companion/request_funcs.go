package companion

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/kabili207/meshcore-go/core"
)

// The older request callbacks don't report the route or timeout, so their SENT
// replies keep the fixed values the server used before the Result variants.
const (
	legacyFloodTimeout  = 12 * time.Second
	legacyDirectTimeout = 4 * time.Second
)

func legacyResult(tag uint32, flood bool) RequestResult {
	if flood {
		return RequestResult{Tag: tag, Flood: true, EstTimeout: legacyFloodTimeout}
	}
	return RequestResult{Tag: tag, EstTimeout: legacyDirectTimeout}
}

func loginFunc(cfg Config) func(context.Context, core.MeshCoreID, string) (RequestResult, error) {
	if cfg.SendLoginResult != nil || cfg.SendLogin == nil {
		return cfg.SendLoginResult
	}
	return func(ctx context.Context, to core.MeshCoreID, password string) (RequestResult, error) {
		return legacyResult(0, true), cfg.SendLogin(ctx, to, password)
	}
}

func statusFunc(cfg Config) func(context.Context, core.MeshCoreID) (RequestResult, error) {
	if cfg.SendStatusResult != nil || cfg.SendStatus == nil {
		return cfg.SendStatusResult
	}
	// Without the tag, SENT falls back to the pubkey prefix.
	return func(ctx context.Context, to core.MeshCoreID) (RequestResult, error) {
		return legacyResult(binary.LittleEndian.Uint32(to[:4]), true), cfg.SendStatus(ctx, to)
	}
}

func telemetryFunc(cfg Config) func(context.Context, core.MeshCoreID) (RequestResult, error) {
	if cfg.SendTelemetryResult != nil || cfg.SendTelemetry == nil {
		return cfg.SendTelemetryResult
	}
	return func(ctx context.Context, to core.MeshCoreID) (RequestResult, error) {
		tag, err := cfg.SendTelemetry(ctx, to)
		return legacyResult(tag, true), err
	}
}

func requestFunc(
	withResult func(context.Context, core.MeshCoreID, []byte) (RequestResult, error),
	legacy func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error),
) func(context.Context, core.MeshCoreID, []byte) (RequestResult, error) {
	if withResult != nil || legacy == nil {
		return withResult
	}
	return func(ctx context.Context, to core.MeshCoreID, data []byte) (RequestResult, error) {
		tag, flood, err := legacy(ctx, to, data)
		return legacyResult(tag, flood), err
	}
}

func traceFunc(cfg Config) func(context.Context, uint32, uint32, uint8, []byte) (RequestResult, error) {
	if cfg.SendTraceResult != nil || cfg.SendTrace == nil {
		return cfg.SendTraceResult
	}
	return func(ctx context.Context, tag, authCode uint32, flags uint8, path []byte) (RequestResult, error) {
		return RequestResult{EstTimeout: legacyFloodTimeout}, cfg.SendTrace(ctx, tag, authCode, flags, path)
	}
}
