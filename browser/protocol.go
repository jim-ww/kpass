package browser

// The actions the extension sends. Anything else is answered with
// ErrorIncorrectAction.
const (
	ActionChangePublicKeys   = "change-public-keys"
	ActionGetDatabaseHash    = "get-databasehash"
	ActionAssociate          = "associate"
	ActionTestAssociate      = "test-associate"
	ActionGetLogins          = "get-logins"
	ActionSetLogin           = "set-login"
	ActionGeneratePassword   = "generate-password"
	ActionGetTOTP            = "get-totp"
	ActionLockDatabase       = "lock-database"
	ActionGetDatabaseGroups  = "get-database-groups"
	ActionCreateNewGroup     = "create-new-group"
	ActionRequestAutotype    = "request-autotype"
	ActionGetDatabaseEntries = "get-database-entries"
)

// The error codes the extension knows, which decide the message it shows the
// user. Sending the wrong one turns a clear problem into a confusing one.
const (
	ErrorDatabaseNotOpened      = 1
	ErrorDatabaseHashNotReceive = 2
	ErrorClientPublicKeyNotRecv = 3
	ErrorCannotDecryptMessage   = 4
	ErrorTimeoutOrNotConnected  = 5
	ErrorActionCancelledOrDenie = 6
	ErrorMessageEncryptionFail  = 7
	ErrorAssociationFailed      = 8
	ErrorKeyChangeFailed        = 9
	ErrorEncryptionKeyUnrecogni = 10
	ErrorNoSavedDatabases       = 11
	ErrorIncorrectAction        = 12
	ErrorEmptyMessageReceived   = 13
	ErrorNoURLProvided          = 14
	ErrorNoLoginsFound          = 15
	ErrorUnknown                = 16
	ErrorNoGroupsFound          = 17
	ErrorCannotCreateNewGroup   = 18
	ErrorNoValidUUIDProvided    = 19
	ErrorEmptyPassword          = 20
)

// envelope is the outer message on the wire. Everything but the handshake
// carries its real content encrypted in Message.
type envelope struct {
	Action    string `json:"action,omitempty"`
	Message   string `json:"message,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
	ClientID  string `json:"clientID,omitempty"`
	PublicKey string `json:"publicKey,omitempty"`

	// Present on a handshake reply and on errors, which are not encrypted.
	Version   string `json:"version,omitempty"`
	Success   string `json:"success,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`

	// TriggerUnlock asks for the database to be unlocked; kpass cannot prompt
	// on the extension's behalf, so it is read but not acted on.
	TriggerUnlock string `json:"triggerUnlock,omitempty"`
}

// request is the decrypted content the extension sends.
type request struct {
	Action string `json:"action"`

	// Association.
	Key   string `json:"key,omitempty"`
	IDKey string `json:"idKey,omitempty"`
	ID    string `json:"id,omitempty"`

	// Credential lookup and saving.
	URL       string          `json:"url,omitempty"`
	SubmitURL string          `json:"submitUrl,omitempty"`
	HTTPAuth  string          `json:"httpAuth,omitempty"`
	Keys      []associatedKey `json:"keys,omitempty"`

	Login     string `json:"login,omitempty"`
	Password  string `json:"password,omitempty"`
	UUID      string `json:"uuid,omitempty"`
	Group     string `json:"group,omitempty"`
	GroupUUID string `json:"groupUuid,omitempty"`
	GroupName string `json:"groupName,omitempty"`

	Search string `json:"search,omitempty"`
}

// associatedKey is one browser profile the database has been associated with.
type associatedKey struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// response is the decrypted content sent back. The extension checks Nonce
// against the nonce it sent, so a reply cannot be replayed from another
// exchange.
type response struct {
	Action  string `json:"action,omitempty"`
	Version string `json:"version"`
	Success string `json:"success"`
	Nonce   string `json:"nonce"`
	Hash    string `json:"hash,omitempty"`
	ID      string `json:"id,omitempty"`

	Count   *int         `json:"count,omitempty"`
	Entries []loginEntry `json:"entries,omitempty"`
	Groups  *groupTree   `json:"groups,omitempty"`

	Password string `json:"password,omitempty"`
	TOTP     string `json:"totp,omitempty"`
}

// loginEntry is one credential offered to the extension.
type loginEntry struct {
	Login        string        `json:"login"`
	Name         string        `json:"name"`
	Password     string        `json:"password"`
	UUID         string        `json:"uuid"`
	Group        string        `json:"group,omitempty"`
	Expired      string        `json:"expired,omitempty"`
	TOTP         string        `json:"totp,omitempty"`
	StringFields []stringField `json:"stringFields,omitempty"`
}

// stringField is a custom field the extension can fill. Only fields whose name
// starts with KPH: are offered, which is the convention the extension uses.
type stringField map[string]string

// groupTree is the group hierarchy the extension shows when saving a password.
type groupTree struct {
	Groups []groupNode `json:"groups"`
}

type groupNode struct {
	Name     string      `json:"name"`
	UUID     string      `json:"uuid"`
	Children []groupNode `json:"children"`
}
