;; Eclipse-Preserve-Chain

;; System response codes for operational feedback
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_LABEL_INVALID (err u303))
(define-constant ERR_MEASUREMENT_INVALID (err u304))
(define-constant ERR_FORBIDDEN (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_ACTION_BLOCKED (err u307))
(define-constant ERR_NO_PERMISSION (err u308))
(define-constant ERR_AUTH_FAILED (err u309))
(define-constant ERR_ADDRESS_INVALID (err u310))
(define-constant ERR_WATCH_EXISTS (err u311))
(define-constant ERR_WATCH_MISSING (err u312))

;; Primary system controller designation
(define-constant PROTOCOL_OVERSEER tx-sender)

;; Global tracking variable for entry enumeration
(define-data-var entry-index uint u0)

;; Primary storage structure for celestial entries
(define-map celestial-registry
  { entry-id: uint }
  {
    label-text: (string-ascii 64),
    custodian-address: principal,
    mass-measurement: uint,
    registration-height: uint,
    location-identifier: (string-ascii 32),
    metadata-description: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Watchlist preferences for custodians
(define-map custodian-watchlist
  { watcher-address: principal, watched-entry: uint }
  {
    watch-initiated: uint,
    watch-updated: uint
  }
)

;; Permission registry for viewing rights
(define-map viewing-rights
  { entry-id: uint, viewer-address: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    grant-height: uint
  }
)

;; Validation helper for entry existence
(define-private (does-entry-exist (entry-identifier uint))
  (is-some (map-get? celestial-registry { entry-id: entry-identifier }))
)

;; Custodian authority verification
(define-private (is-custodian-authorized (entry-identifier uint) (custodian-check principal))
  (match (map-get? celestial-registry { entry-id: entry-identifier })
    registry-entry (is-eq (get custodian-address registry-entry) custodian-check)
    false
  )
)

;; Principal validity checker
(define-private (is-valid-principal (principal-to-check principal))
  (not (is-eq principal-to-check 'ST000000000000000000002AMW42H))
)

;; View permission verification
(define-private (has-view-permission (entry-identifier uint) (viewer-check principal))
  (match (map-get? viewing-rights { entry-id: entry-identifier, viewer-address: viewer-check })
    rights-record (get is-permitted rights-record)
    false
  )
)

;; Watchlist existence check
(define-private (is-on-watchlist (entry-identifier uint) (watcher-check principal))
  (is-some (map-get? custodian-watchlist { watcher-address: watcher-check, watched-entry: entry-identifier }))
)

;; Single classification label validator
(define-private (verify-label-format (label-input (string-ascii 32)))
  (and 
    (> (len label-input) u0)
    (< (len label-input) u33)
  )
)

;; Collection of labels validator
(define-private (verify-label-list (label-collection (list 10 (string-ascii 32))))
  (and
    (> (len label-collection) u0)
    (<= (len label-collection) u10)
    (is-eq (len (filter verify-label-format label-collection)) (len label-collection))
  )
)

;; Multi-stage authentication mechanism
(define-public (execute-authentication-protocol (entry-identifier uint) (verification-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
      (rights-record (unwrap! (map-get? viewing-rights { entry-id: entry-identifier, viewer-address: tx-sender }) ERR_NO_PERMISSION))
      (computed-hash (+ entry-identifier block-height (get mass-measurement registry-entry)))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (has-view-permission entry-identifier tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len operation-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-label) u33) ERR_LABEL_INVALID)
    (asserts! (> verification-code u0) ERR_AUTH_FAILED)
    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_AUTH_FAILED)

    (map-set viewing-rights
      { entry-id: entry-identifier, viewer-address: tx-sender }
      (merge rights-record { grant-height: block-height })
    )
    (ok computed-hash)
  )
)

;; Entry data integrity validation routine
(define-public (validate-entry-integrity (entry-identifier uint))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
      (custodian-rights (map-get? viewing-rights { entry-id: entry-identifier, viewer-address: (get custodian-address registry-entry) }))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized entry-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (is-some custodian-rights) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get label-text registry-entry)) u0) (< (len (get label-text registry-entry)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get mass-measurement registry-entry) u0) (< (get mass-measurement registry-entry) u1000000000)) ERR_MEASUREMENT_INVALID)
    (asserts! (and (> (len (get location-identifier registry-entry)) u0) (< (len (get location-identifier registry-entry)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get metadata-description registry-entry)) u0) (< (len (get metadata-description registry-entry)) u129)) ERR_LABEL_INVALID)
    (asserts! (verify-label-list (get classification-labels registry-entry)) ERR_LABEL_INVALID)
    (ok true)
  )
)

;; Critical custodian transfer for emergency situations
(define-public (transfer-custodian-emergency (entry-identifier uint) (new-custodian principal) (reason-text (string-ascii 64)))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OVERSEER) ERR_FORBIDDEN)
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-valid-principal new-custodian) ERR_ADDRESS_INVALID)
    (asserts! (> (len reason-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len reason-text) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-custodian (get custodian-address registry-entry))) ERR_AUTH_FAILED)

    (map-set celestial-registry
      { entry-id: entry-identifier }
      (merge registry-entry { custodian-address: new-custodian })
    )
    (map-set viewing-rights
      { entry-id: entry-identifier, viewer-address: new-custodian }
      {
        is-permitted: true,
        granted-by: PROTOCOL_OVERSEER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Activity logging for audit trail purposes
(define-public (log-activity-event (entry-identifier uint) (event-type (string-ascii 32)) (event-metadata (string-ascii 96)))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (has-view-permission entry-identifier tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len event-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-type) u33) ERR_LABEL_INVALID)
    (asserts! (> (len event-metadata) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-metadata) u97) ERR_LABEL_INVALID)

    (map-set viewing-rights
      { entry-id: entry-identifier, viewer-address: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Initial entry registration into the celestial registry
(define-public (register-new-entry (label-input (string-ascii 64)) (mass-value uint) (location-code (string-ascii 32)) 
                                   (description-text (string-ascii 128)) (label-list (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-index) u1))
    )
    (asserts! (> (len label-input) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label-input) u65) ERR_LABEL_INVALID)
    (asserts! (> mass-value u0) ERR_MEASUREMENT_INVALID)
    (asserts! (< mass-value u1000000000) ERR_MEASUREMENT_INVALID)
    (asserts! (> (len location-code) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location-code) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len description-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len description-text) u129) ERR_LABEL_INVALID)
    (asserts! (verify-label-list label-list) ERR_LABEL_INVALID)

    (map-insert celestial-registry
      { entry-id: new-entry-id }
      {
        label-text: label-input,
        custodian-address: tx-sender,
        mass-measurement: mass-value,
        registration-height: block-height,
        location-identifier: location-code,
        metadata-description: description-text,
        classification-labels: label-list
      }
    )
    (map-insert viewing-rights
      { entry-id: new-entry-id, viewer-address: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (var-set entry-index new-entry-id)
    (ok new-entry-id)
  )
)

;; Add entry to personal watchlist
(define-public (watchlist-add-entry (entry-identifier uint))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (has-view-permission entry-identifier tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (is-on-watchlist entry-identifier tx-sender)) ERR_WATCH_EXISTS)

    (map-insert custodian-watchlist
      { watcher-address: tx-sender, watched-entry: entry-identifier }
      {
        watch-initiated: block-height,
        watch-updated: block-height
      }
    )
    (ok true)
  )
)

;; Grant viewing access to another principal
(define-public (grant-view-access (entry-identifier uint) (recipient-principal principal))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized entry-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_AUTH_FAILED)

    (map-set viewing-rights
      { entry-id: entry-identifier, viewer-address: recipient-principal }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Revoke viewing access from a principal
(define-public (revoke-view-access (entry-identifier uint) (target-principal principal))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
      (rights-record (unwrap! (map-get? viewing-rights { entry-id: entry-identifier, viewer-address: target-principal }) ERR_FORBIDDEN))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized entry-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_AUTH_FAILED)

    (map-delete viewing-rights { entry-id: entry-identifier, viewer-address: target-principal })
    (if (is-on-watchlist entry-identifier target-principal)
      (map-delete custodian-watchlist { watcher-address: target-principal, watched-entry: entry-identifier })
      true
    )
    (ok true)
  )
)

;; Read-only access status check
(define-read-only (query-access-status (entry-identifier uint) (queried-principal principal))
  (ok (has-view-permission entry-identifier queried-principal))
)

;; Update existing entry data
(define-public (update-entry-data (entry-identifier uint) (new-label (string-ascii 64)) (new-mass uint) 
                                  (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-address registry-entry) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len new-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-label) u65) ERR_LABEL_INVALID)
    (asserts! (> new-mass u0) ERR_MEASUREMENT_INVALID)
    (asserts! (< new-mass u1000000000) ERR_MEASUREMENT_INVALID)
    (asserts! (> (len new-location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-description) u129) ERR_LABEL_INVALID)
    (asserts! (verify-label-list new-labels) ERR_LABEL_INVALID)

    (map-set celestial-registry
      { entry-id: entry-identifier }
      (merge registry-entry { 
        label-text: new-label, 
        mass-measurement: new-mass, 
        location-identifier: new-location, 
        metadata-description: new-description, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

;; Transfer custodianship to new principal
(define-public (transfer-custodianship (entry-identifier uint) (new-custodian-principal principal))
  (let
    (
      (registry-entry (unwrap! (map-get? celestial-registry { entry-id: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized entry-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-eq new-custodian-principal tx-sender)) ERR_AUTH_FAILED)
    (asserts! (is-valid-principal new-custodian-principal) ERR_ADDRESS_INVALID)

    (map-set celestial-registry
      { entry-id: entry-identifier }
      (merge registry-entry { custodian-address: new-custodian-principal })
    )
    (map-set viewing-rights
      { entry-id: entry-identifier, viewer-address: new-custodian-principal }
      {
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

