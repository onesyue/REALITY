package reality

import (
	"crypto/sha256"
	"sync"
	"time"
)

const (
	replayShardCount    = 64
	replaySetsPerShard  = 64
	replayWaysPerSet    = 8
	defaultReplayWindow = 5 * time.Minute

	defaultRealityDialTimeout      = 10 * time.Second
	defaultRealityHandshakeTimeout = 15 * time.Second
)

type replaySlot struct {
	expiresUnixNano int64
	tag             [16]byte
}

type replayShard struct {
	mu   sync.Mutex
	sets [replaySetsPerShard][replayWaysPerSet]replaySlot
}

// sessionReplayFilter is a fixed-size, 64-shard, 8-way set-associative cache
// (~768 KiB static memory, zero heap growth) that detects replayed REALITY
// SessionIds with millisecond/nanosecond precision across the configured
// MaxTimeDiff window (default 5m) and forces replayed ClientHellos onto the
// transparent Dest fallback path.
type sessionReplayFilter struct {
	shards [replayShardCount]replayShard
}

var globalSessionReplayFilter sessionReplayFilter

func (f *sessionReplayFilter) checkAndRecord(
	privateKey, peerPub, random, ciphertext []byte,
	maxTimeDiff time.Duration,
	now time.Time,
) bool {
	if len(ciphertext) == 0 {
		return false
	}
	window := maxTimeDiff
	if window <= 0 {
		window = defaultReplayWindow
	}
	nowNano := now.UnixNano()
	expNano := now.Add(window).UnixNano()

	h := sha256.New()
	_, _ = h.Write(privateKey)
	_, _ = h.Write(peerPub)
	_, _ = h.Write(random)
	_, _ = h.Write(ciphertext)
	var sum [32]byte
	_ = h.Sum(sum[:0])

	shardIdx := sum[0] & (replayShardCount - 1)
	setIdx := sum[1] & (replaySetsPerShard - 1)
	var tag [16]byte
	copy(tag[:], sum[16:32])

	shard := &f.shards[shardIdx]
	shard.mu.Lock()
	set := &shard.sets[setIdx]

	victimWay := 0
	victimExp := set[0].expiresUnixNano
	foundExpired := victimExp <= nowNano

	for w := 0; w < replayWaysPerSet; w++ {
		slotExp := set[w].expiresUnixNano
		if slotExp > nowNano {
			if set[w].tag == tag {
				shard.mu.Unlock()
				return true
			}
			if !foundExpired && slotExp < victimExp {
				victimWay = w
				victimExp = slotExp
			}
		} else if !foundExpired {
			foundExpired = true
			victimWay = w
			victimExp = slotExp
		}
	}

	set[victimWay] = replaySlot{
		expiresUnixNano: expNano,
		tag:             tag,
	}
	shard.mu.Unlock()
	return false
}
