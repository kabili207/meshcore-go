package sqlite

import (
	"database/sql"
	"errors"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/nodedir"
)

const nodeColumns = `id, name, type, lat, lon, advert_ts, last_heard, hop_count, advert`

// SaveNode inserts or updates a node in the directory.
func (s *Store) SaveNode(n *nodedir.Node) error {
	if s.closed.Load() {
		return nil
	}
	_, err := s.db.Exec(`
		INSERT INTO nodes (`+nodeColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET
			name = excluded.name, type = excluded.type, lat = excluded.lat,
			lon = excluded.lon, advert_ts = excluded.advert_ts,
			last_heard = excluded.last_heard, hop_count = excluded.hop_count,
			advert = excluded.advert`,
		n.ID[:], n.Name, n.Type, n.Lat, n.Lon, n.AdvertTimestamp, n.LastHeard.UnixMilli(), n.HopCount, n.Advert)
	return err
}

// GetNode returns the node with this key, or nil.
func (s *Store) GetNode(id core.MeshCoreID) (*nodedir.Node, error) {
	return s.getNode(`SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id[:])
}

// GetNodeByName returns the node advertising name, preferring companions, then
// the most recently heard. See nodedir.Store.
func (s *Store) GetNodeByName(name string) (*nodedir.Node, error) {
	return s.getNode(`
		SELECT `+nodeColumns+` FROM nodes WHERE name = ?
		ORDER BY type = ? DESC, last_heard DESC LIMIT 1`, name, codec.NodeTypeChat)
}

// PruneNodes deletes nodes last heard before cutoff, oldest first, stopping
// once keep remain when keep is above zero.
func (s *Store) PruneNodes(cutoff time.Time, keep int) (int, error) {
	if s.closed.Load() {
		return 0, nil
	}
	// A negative LIMIT is no limit in SQLite.
	limit := `-1`
	if keep > 0 {
		limit = `max((SELECT COUNT(*) FROM nodes) - ?2, 0)`
	}
	res, err := s.db.Exec(`
		DELETE FROM nodes WHERE id IN (
			SELECT id FROM nodes WHERE last_heard < ?1
			ORDER BY last_heard LIMIT `+limit+`)`, cutoff.UnixMilli(), keep)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func (s *Store) getNode(query string, args ...any) (*nodedir.Node, error) {
	var (
		n         nodedir.Node
		id        []byte
		lat, lon  sql.NullFloat64
		lastHeard int64
	)
	err := s.db.QueryRow(query, args...).Scan(&id, &n.Name, &n.Type, &lat, &lon,
		&n.AdvertTimestamp, &lastHeard, &n.HopCount, &n.Advert)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	copy(n.ID[:], id)
	if lat.Valid && lon.Valid {
		n.Lat, n.Lon = &lat.Float64, &lon.Float64
	}
	n.LastHeard = time.UnixMilli(lastHeard)
	return &n, nil
}
