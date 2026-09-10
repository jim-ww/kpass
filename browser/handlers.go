package browser

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
	"github.com/tobischo/gokeepasslib/v3"
)

// associationPrefix is where a browser profile's key is kept in the database's
// custom data. It is KeePassXC's prefix, so an association made there is
// recognised here and the other way round.
const associationPrefix = "KPXC_BROWSER_"

// dispatch runs one request and returns either a response or an error code.
func (sess *session) dispatch(req request) (response, int) {
	switch req.Action {
	case ActionGetDatabaseHash:
		return sess.databaseHash()
	case ActionAssociate:
		return sess.associate(req)
	case ActionTestAssociate:
		return sess.testAssociate(req)
	case ActionGetLogins:
		return sess.getLogins(req)
	case ActionSetLogin:
		return sess.setLogin(req)
	case ActionGeneratePassword:
		return sess.generatePassword()
	case ActionGetTOTP:
		return sess.getTOTP(req)
	case ActionLockDatabase:
		return sess.lockDatabase()
	case ActionGetDatabaseGroups:
		return sess.databaseGroups()
	case ActionCreateNewGroup:
		return sess.createGroup(req)
	case ActionRequestAutotype:
		return sess.requestAutotype(req)
	default:
		return response{}, ErrorIncorrectAction
	}
}

// database opens the database, turning a locked one into the code the extension
// shows as "database not opened".
func (sess *session) database() (*kdbx.DB, int) {
	db, err := sess.server.Vault.Database()
	if err != nil {
		if !errors.Is(err, ErrLocked) {
			sess.server.log().Error("browser request could not read the database", "err", err)
		}
		return nil, ErrorDatabaseNotOpened
	}
	return db, 0
}

func (sess *session) databaseHash() (response, int) {
	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}
	hash, err := databaseHash(db)
	if err != nil {
		return response{}, ErrorUnknown
	}
	return response{Hash: hash}, 0
}

// associate records a browser profile's key in the database, which is what lets
// it prove who it is on later connections.
func (sess *session) associate(req request) (response, int) {
	key, err := decodeKey(req.Key)
	if err != nil || *key != *sess.clientKey {
		// The key being associated has to be the one this connection is
		// encrypted with, or anything on the socket could associate any key.
		return response{}, ErrorAssociationFailed
	}
	if req.IDKey == "" {
		return response{}, ErrorAssociationFailed
	}

	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}

	id := associationName(db, sess.clientID)
	if !sess.server.approver().Associate(id) {
		return response{}, ErrorActionCancelledOrDenie
	}

	setCustomData(db, associationPrefix+id, req.IDKey)
	if err := sess.server.Vault.Save(db); err != nil {
		sess.server.log().Error("could not record the browser association", "err", err)
		return response{}, ErrorAssociationFailed
	}

	hash, err := databaseHash(db)
	if err != nil {
		return response{}, ErrorUnknown
	}
	sess.server.log().Info("associated a browser", "id", id)
	return response{ID: id, Hash: hash}, 0
}

// associationName picks a name for a new association that does not collide with
// one already recorded.
func associationName(db *kdbx.DB, clientID string) string {
	base := "kpgo"
	if clientID != "" {
		base = "browser"
	}

	if _, ok := customData(db, associationPrefix+base); !ok {
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if _, ok := customData(db, associationPrefix+candidate); !ok {
			return candidate
		}
	}
}

func (sess *session) testAssociate(req request) (response, int) {
	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}
	if req.ID == "" || req.Key == "" {
		return response{}, ErrorAssociationFailed
	}

	stored, ok := customData(db, associationPrefix+req.ID)
	if !ok || stored != req.Key {
		return response{}, ErrorAssociationFailed
	}

	hash, err := databaseHash(db)
	if err != nil {
		return response{}, ErrorUnknown
	}
	return response{ID: req.ID, Hash: hash}, 0
}

// associatedID returns the name of whichever association in the request the
// database actually knows.
func associatedID(db *kdbx.DB, keys []associatedKey) (string, bool) {
	for _, key := range keys {
		if stored, ok := customData(db, associationPrefix+key.ID); ok && stored == key.Key {
			return key.ID, true
		}
	}
	return "", false
}

func (sess *session) getLogins(req request) (response, int) {
	if req.URL == "" {
		return response{}, ErrorNoURLProvided
	}

	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}

	id, ok := associatedID(db, req.Keys)
	if !ok {
		return response{}, ErrorAssociationFailed
	}
	if !sess.server.approver().Access(id, req.URL) {
		return response{}, ErrorActionCancelledOrDenie
	}

	matches := MatchingEntries(db, req.URL)
	if len(matches) == 0 {
		return response{}, ErrorNoLoginsFound
	}

	entries := make([]loginEntry, 0, len(matches))
	for _, entry := range matches {
		entries = append(entries, describeEntry(entry))
	}

	hash, err := databaseHash(db)
	if err != nil {
		return response{}, ErrorUnknown
	}

	count := len(entries)
	sess.server.log().Info("served credentials", "url", req.URL, "count", count, "association", id)
	return response{Count: &count, Entries: entries, Hash: hash}, 0
}

// describeEntry renders one entry the way the extension expects it.
func describeEntry(entry *kdbx.Entry) loginEntry {
	out := loginEntry{
		Login:    entry.Username(),
		Name:     entry.Title(),
		Password: entry.Password(),
		UUID:     uuidHex(entry),
		Group:    entry.Group().Path(),
	}
	if entry.Expired() {
		out.Expired = "true"
	}
	if config, err := entry.TOTP(); err == nil {
		if code, err := config.Generate(now()); err == nil {
			out.TOTP = code
		}
	}

	// Only fields the extension is meant to fill are offered; the rest of an
	// entry is none of the browser's business.
	for field := range entry.Fields() {
		if strings.HasPrefix(field.Key, "KPH: ") {
			out.StringFields = append(out.StringFields, stringField{field.Key: field.Value})
		}
	}
	return out
}

func (sess *session) setLogin(req request) (response, int) {
	if req.URL == "" {
		return response{}, ErrorNoURLProvided
	}
	if req.Password == "" {
		return response{}, ErrorEmptyPassword
	}

	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}
	id, ok := associatedID(db, req.Keys)
	if !ok {
		if _, single := customData(db, associationPrefix+req.ID); !single || req.ID == "" {
			return response{}, ErrorAssociationFailed
		}
		id = req.ID
	}
	if !sess.server.approver().Access(id, req.URL) {
		return response{}, ErrorActionCancelledOrDenie
	}

	if req.UUID != "" {
		entry, found := entryByHexUUID(db, req.UUID)
		if !found {
			return response{}, ErrorNoValidUUIDProvided
		}
		entry.PushHistory()
		entry.SetField(kdbx.FieldUsername, req.Login)
		entry.SetField(kdbx.FieldPassword, req.Password)
		if err := sess.server.Vault.Save(db); err != nil {
			sess.server.log().Error("could not update an entry for the browser", "err", err)
			return response{}, ErrorUnknown
		}
		sess.server.log().Info("updated an entry from the browser", "entry", entry.Path())
		return response{}, 0
	}

	group, err := targetGroup(db, req)
	if err != nil {
		return response{}, ErrorCannotCreateNewGroup
	}
	entry, err := group.AddEntry(uniqueTitle(group, titleFor(req.URL)))
	if err != nil {
		return response{}, ErrorUnknown
	}
	entry.SetField(kdbx.FieldUsername, req.Login)
	entry.SetField(kdbx.FieldPassword, req.Password)
	entry.SetField(kdbx.FieldURL, req.URL)

	if err := sess.server.Vault.Save(db); err != nil {
		sess.server.log().Error("could not save an entry from the browser", "err", err)
		return response{}, ErrorUnknown
	}
	sess.server.log().Info("saved an entry from the browser", "entry", entry.Path())
	return response{}, 0
}

// targetGroup is where a new entry goes: the group the extension named, or the
// root.
func targetGroup(db *kdbx.DB, req request) (*kdbx.Group, error) {
	if req.GroupUUID != "" {
		if group, ok := groupByHexUUID(db, req.GroupUUID); ok {
			return group, nil
		}
	}
	if req.Group != "" {
		return db.EnsureGroup(req.Group)
	}
	return db.Root()
}

func (sess *session) generatePassword() (response, int) {
	password, err := genpass.Password(genpass.Options{Length: 24, Sets: genpass.DefaultSets | genpass.Special})
	if err != nil {
		return response{}, ErrorUnknown
	}
	// Both spellings are filled in: the extension has used each of them.
	return response{
		Password: password,
		Entries:  []loginEntry{{Login: fmt.Sprintf("%.0f", genpass.EstimatePassword(password).Entropy), Password: password}},
	}, 0
}

func (sess *session) getTOTP(req request) (response, int) {
	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}
	entry, ok := entryByHexUUID(db, req.UUID)
	if !ok {
		return response{}, ErrorNoValidUUIDProvided
	}
	config, err := entry.TOTP()
	if err != nil {
		return response{}, ErrorNoLoginsFound
	}
	code2, err := config.Generate(now())
	if err != nil {
		return response{}, ErrorUnknown
	}
	return response{TOTP: code2}, 0
}

func (sess *session) lockDatabase() (response, int) {
	if err := sess.server.Vault.Lock(); err != nil {
		return response{}, ErrorUnknown
	}
	sess.server.log().Info("locked at the browser's request")
	return response{}, 0
}

func (sess *session) databaseGroups() (response, int) {
	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}
	root, err := db.Root()
	if err != nil {
		return response{}, ErrorNoGroupsFound
	}
	return response{Groups: &groupTree{Groups: []groupNode{groupNodeOf(root)}}}, 0
}

func groupNodeOf(g *kdbx.Group) groupNode {
	uuid := g.Raw().UUID
	node := groupNode{Name: g.Name(), UUID: hex.EncodeToString(uuid[:]), Children: []groupNode{}}
	for child := range g.Groups() {
		node.Children = append(node.Children, groupNodeOf(child))
	}
	return node
}

func (sess *session) createGroup(req request) (response, int) {
	if req.GroupName == "" {
		return response{}, ErrorCannotCreateNewGroup
	}

	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}
	group, err := db.EnsureGroup(req.GroupName)
	if err != nil {
		return response{}, ErrorCannotCreateNewGroup
	}
	if err := sess.server.Vault.Save(db); err != nil {
		return response{}, ErrorCannotCreateNewGroup
	}

	uuid := group.Raw().UUID
	return response{
		Groups: &groupTree{Groups: []groupNode{{Name: group.Name(), UUID: hex.EncodeToString(uuid[:])}}},
	}, 0
}

// requestAutotype types the credentials for a site into the window the browser
// is showing, which is what the extension's auto-type button asks for.
func (sess *session) requestAutotype(req request) (response, int) {
	if sess.server.AutoType == nil {
		return response{}, ErrorActionCancelledOrDenie
	}
	if req.Search == "" {
		return response{}, ErrorNoURLProvided
	}

	db, code := sess.database()
	if code != 0 {
		return response{}, code
	}

	matches := MatchingEntries(db, req.Search)
	if len(matches) == 0 {
		return response{}, ErrorNoLoginsFound
	}
	if !sess.server.approver().Access("", req.Search) {
		return response{}, ErrorActionCancelledOrDenie
	}

	if err := sess.server.AutoType(matches[0]); err != nil {
		sess.server.log().Error("auto-type from the browser failed", "err", err)
		return response{}, ErrorUnknown
	}
	sess.server.log().Info("typed an entry for the browser", "entry", matches[0].Path())
	return response{}, 0
}

// customData reads a value from the database's own settings, where associations
// are kept.
func customData(db *kdbx.DB, key string) (string, bool) {
	for _, item := range db.Raw().Content.Meta.CustomData {
		if item.Key == key {
			return item.Value, true
		}
	}
	return "", false
}

func setCustomData(db *kdbx.DB, key, value string) {
	meta := db.Raw().Content.Meta
	for i := range meta.CustomData {
		if meta.CustomData[i].Key == key {
			meta.CustomData[i].Value = value
			return
		}
	}
	meta.CustomData = append(meta.CustomData, gokeepasslib.CustomData{Key: key, Value: value})
}

func uuidHex(entry *kdbx.Entry) string {
	uuid := entry.UUID()
	return hex.EncodeToString(uuid[:])
}

func entryByHexUUID(db *kdbx.DB, want string) (*kdbx.Entry, bool) {
	want = strings.ToLower(strings.TrimSpace(want))
	for entry := range db.Entries() {
		if uuidHex(entry) == want {
			return entry, true
		}
	}
	return nil, false
}

func groupByHexUUID(db *kdbx.DB, want string) (*kdbx.Group, bool) {
	want = strings.ToLower(strings.TrimSpace(want))

	root, err := db.Root()
	if err != nil {
		return nil, false
	}
	var find func(*kdbx.Group) (*kdbx.Group, bool)
	find = func(g *kdbx.Group) (*kdbx.Group, bool) {
		uuid := g.Raw().UUID
		if hex.EncodeToString(uuid[:]) == want {
			return g, true
		}
		for child := range g.Groups() {
			if found, ok := find(child); ok {
				return found, ok
			}
		}
		return nil, false
	}
	return find(root)
}

func uniqueTitle(group *kdbx.Group, title string) string {
	taken := func(candidate string) bool {
		for entry := range group.Entries() {
			if entry.Title() == candidate {
				return true
			}
		}
		return false
	}
	if !taken(title) {
		return title
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s (%d)", title, i)
		if !taken(candidate) {
			return candidate
		}
	}
}
