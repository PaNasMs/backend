package modulelifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const catalogWatermark = "official-catalog.json"

type catalogStamp struct {
	Issued int64
	Digest string
}

// Lock the directory because atomic replacement changes the watermark inode.
// A repository removal or signer rotation must not reset the last accepted date.
func (s lifecycle) acceptCatalog(raw []byte, issued, expires, now int64) error {
	if issued <= 0 || issued > now+300 || expires <= now || expires <= issued || expires-issued > 30*86400 {
		return reject("Invalid or expired official catalog. Check the NAS clock and refresh the repository.")
	}
	dir, err := s.configDir()
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	next := catalogStamp{issued, hex.EncodeToString(sum[:])}
	data, err := readOwnedAt(dir, catalogWatermark, s.owner, 1024)
	if err == nil {
		var last catalogStamp
		if json.Unmarshal(data, &last) != nil || last.Issued <= 0 || !catalogHash.MatchString(last.Digest) {
			return reject("Invalid official catalog history")
		}
		if next == last {
			// A previous rename may have succeeded before its directory sync failed.
			return syncDir(dir)
		}
		if issued <= last.Issued {
			return reject("Official catalog is older than or conflicts with the accepted snapshot")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err = json.Marshal(next)
	if err != nil {
		return err
	}
	return atomicAt(dir, catalogWatermark, data, 0600, s.owner)
}
