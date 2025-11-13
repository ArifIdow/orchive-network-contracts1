;; orchive-network

;; State variable for tracking record identifiers
(define-data-var record-counter uint u0)

;; Administrative authority designation
(define-constant ADMIN_PRINCIPAL tx-sender)

;; Response codes for operation failures
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_NAME (err u403))
(define-constant ERR_INVALID_MASS (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_INVALID_ZONE (err u406))
(define-constant ERR_OPERATION_BLOCKED (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_INVALID_AUTH_TOKEN (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_MONITOR_EXISTS (err u411))
(define-constant ERR_MONITOR_NOT_FOUND (err u412))

;; Storage for archive record information
(define-map archive-records
  { record-id: uint }
  {
    record-name: (string-ascii 64),
    owner-principal: principal,
    mass-units: uint,
    block-created: uint,
    zone-identifier: (string-ascii 32),
    info-text: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Storage for access permissions
(define-map access-permissions
  { record-id: uint, accessor-principal: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; Storage for monitoring relationships
(define-map monitoring-records
  { monitor-principal: principal, record-id: uint }
  {
    started-at-block: uint,
    last-updated-block: uint
  }
)

;; Verify record existence in storage
(define-private (record-is-present? (rid uint))
  (is-some (map-get? archive-records { record-id: rid }))
)

;; Verify principal owns specified record
(define-private (caller-owns-record? (rid uint) (caller principal))
  (match (map-get? archive-records { record-id: rid })
    record-info (is-eq (get owner-principal record-info) caller)
    false
  )
)

;; Verify principal has access to record
(define-private (caller-has-access? (rid uint) (caller principal))
  (match (map-get? access-permissions { record-id: rid, accessor-principal: caller })
    permission-info (get is-permitted permission-info)
    false
  )
)

;; Verify principal is not zero address
(define-private (principal-is-valid? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Verify monitoring relationship exists
(define-private (monitoring-exists? (rid uint) (monitor principal))
  (is-some (map-get? monitoring-records { monitor-principal: monitor, record-id: rid }))
)

;; Verify single tag meets requirements
(define-private (tag-is-valid? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Verify all tags in list are valid
(define-private (tag-list-is-valid? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter tag-is-valid? tags)) (len tags))
  )
)

;; Register new record in archive system
(define-public (register-new-record (name (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                                    (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len name) u0) ERR_INVALID_NAME)
    (asserts! (< (len name) u65) ERR_INVALID_NAME)
    (asserts! (> mass u0) ERR_INVALID_MASS)
    (asserts! (< mass u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len zone) u0) ERR_INVALID_ZONE)
    (asserts! (< (len zone) u33) ERR_INVALID_ZONE)
    (asserts! (> (len info) u0) ERR_INVALID_NAME)
    (asserts! (< (len info) u129) ERR_INVALID_NAME)
    (asserts! (tag-list-is-valid? tags) ERR_INVALID_NAME)

    (map-insert archive-records
      { record-id: new-id }
      {
        record-name: name,
        owner-principal: tx-sender,
        mass-units: mass,
        block-created: block-height,
        zone-identifier: zone,
        info-text: info,
        tag-list: tags
      }
    )

    (map-insert access-permissions
      { record-id: new-id, accessor-principal: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (var-set record-counter new-id)
    (ok new-id)
  )
)

;; Modify existing record data fields
(define-public (modify-record-data (rid uint) (name (string-ascii 64)) (mass uint) 
                                   (zone (string-ascii 32)) (info (string-ascii 128)) 
                                   (tags (list 10 (string-ascii 32))))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-info) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len name) u0) ERR_INVALID_NAME)
    (asserts! (< (len name) u65) ERR_INVALID_NAME)
    (asserts! (> mass u0) ERR_INVALID_MASS)
    (asserts! (< mass u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len zone) u0) ERR_INVALID_ZONE)
    (asserts! (< (len zone) u33) ERR_INVALID_ZONE)
    (asserts! (> (len info) u0) ERR_INVALID_NAME)
    (asserts! (< (len info) u129) ERR_INVALID_NAME)
    (asserts! (tag-list-is-valid? tags) ERR_INVALID_NAME)

    (map-set archive-records
      { record-id: rid }
      (merge record-info { 
        record-name: name, 
        mass-units: mass, 
        zone-identifier: zone, 
        info-text: info, 
        tag-list: tags 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to different principal
(define-public (transfer-ownership (rid uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (caller-owns-record? rid tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_AUTH_TOKEN)
    (asserts! (principal-is-valid? new-owner) ERR_INVALID_PRINCIPAL)

    (map-set archive-records
      { record-id: rid }
      (merge record-info { owner-principal: new-owner })
    )

    (map-set access-permissions
      { record-id: rid, accessor-principal: new-owner }
      {
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access permission from principal
(define-public (revoke-access (rid uint) (accessor principal))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? access-permissions { record-id: rid, accessor-principal: accessor }) ERR_UNAUTHORIZED))
    )
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (caller-owns-record? rid tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_INVALID_AUTH_TOKEN)

    (map-delete access-permissions { record-id: rid, accessor-principal: accessor })
    (if (monitoring-exists? rid accessor)
      (map-delete monitoring-records { monitor-principal: accessor, record-id: rid })
      true
    )
    (ok true)
  )
)

;; Validate record integrity and constraints
(define-public (validate-record (rid uint))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
      (owner-permission (map-get? access-permissions { record-id: rid, accessor-principal: (get owner-principal record-info) }))
    )
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (caller-owns-record? rid tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some owner-permission) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get record-name record-info)) u0) (< (len (get record-name record-info)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (get mass-units record-info) u0) (< (get mass-units record-info) u1000000000)) ERR_INVALID_MASS)
    (asserts! (and (> (len (get zone-identifier record-info)) u0) (< (len (get zone-identifier record-info)) u33)) ERR_INVALID_ZONE)
    (asserts! (and (> (len (get info-text record-info)) u0) (< (len (get info-text record-info)) u129)) ERR_INVALID_NAME)
    (asserts! (tag-list-is-valid? (get tag-list record-info)) ERR_INVALID_NAME)

    (ok true)
  )
)

;; Execute authentication protocol with validation
(define-public (authenticate-operation (rid uint) (token uint) (op-type (string-ascii 32)))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? access-permissions { record-id: rid, accessor-principal: tx-sender }) ERR_ACCESS_DENIED))
      (hash-value (+ rid block-height (get mass-units record-info)))
    )
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (caller-has-access? rid tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len op-type) u0) ERR_INVALID_NAME)
    (asserts! (< (len op-type) u33) ERR_INVALID_NAME)
    (asserts! (> token u0) ERR_INVALID_AUTH_TOKEN)

    (asserts! (is-eq (mod hash-value u1000) (mod token u1000)) ERR_INVALID_AUTH_TOKEN)

    (map-set access-permissions
      { record-id: rid, accessor-principal: tx-sender }
      (merge permission-info { granted-at-block: block-height })
    )

    (ok hash-value)
  )
)

;; Log activity record for auditing
(define-public (log-activity (rid uint) (activity-type (string-ascii 32)) (activity-info (string-ascii 96)))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (caller-has-access? rid tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len activity-type) u0) ERR_INVALID_NAME)
    (asserts! (< (len activity-type) u33) ERR_INVALID_NAME)
    (asserts! (> (len activity-info) u0) ERR_INVALID_NAME)
    (asserts! (< (len activity-info) u97) ERR_INVALID_NAME)

    (map-set access-permissions
      { record-id: rid, accessor-principal: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; Administrative override for ownership change
(define-public (admin-override-ownership (rid uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-id: rid }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender ADMIN_PRINCIPAL) ERR_UNAUTHORIZED)
    (asserts! (record-is-present? rid) ERR_RECORD_NOT_FOUND)
    (asserts! (principal-is-valid? new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len reason) u0) ERR_INVALID_NAME)
    (asserts! (< (len reason) u65) ERR_INVALID_NAME)
    (asserts! (not (is-eq new-owner (get owner-principal record-info))) ERR_INVALID_AUTH_TOKEN)

    (map-set archive-records
      { record-id: rid }
      (merge record-info { owner-principal: new-owner })
    )

    (map-set access-permissions
      { record-id: rid, accessor-principal: new-owner }
      {
        is-permitted: true,
        granted-by: ADMIN_PRINCIPAL,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

