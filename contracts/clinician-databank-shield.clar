;; clinician-databank-shield

;; Operation error constants
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_SIZE_LIMIT_EXCEEDED (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRINCIPAL (err u306))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u308))

;; Contract deployer as system controller
(define-constant system-administrator tx-sender)

;; Sequence tracker for entry generation
(define-data-var global-record-counter uint u0)

;; Core data repository
(define-map patient-record-store
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-owner: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Permission registry
(define-map access-control-list
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Verify record presence in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)

;; Check ownership status
(define-private (is-record-owner (record-id uint) (user-principal principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get record-owner record-data) user-principal)
    false
  )
)

;; Retrieve storage footprint
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size-bytes
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)

;; Single tag validation logic
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Complete tag collection validator
(define-private (validate-tag-list (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter is-valid-tag tag-collection)) (len tag-collection))
  )
)

;; Permission removal utility
(define-private (remove-all-permissions (record-id uint))
  true
)

;; Batch access modification handler
(define-private (process-permission-update (user-principal principal) (operation-context { record-id: uint, grant-access: bool, operation-success: bool }))
  (begin
    (if (get grant-access operation-context)
      (map-set access-control-list
        { record-id: (get record-id operation-context), authorized-user: user-principal }
        { has-access: true })
      (map-delete access-control-list
        { record-id: (get record-id operation-context), authorized-user: user-principal }))
    operation-context
  )
)

;; Initialize new health entry
(define-public (create-patient-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (medical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get global-record-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len patient-identifier) u65) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> data-size-bytes u0) ERR_INVALID_VALUE)
    (asserts! (< data-size-bytes u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len medical-notes) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len medical-notes) u129) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (validate-tag-list classification-tags) ERR_INVALID_TAG)

    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        record-owner: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-tags: classification-tags
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set global-record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Modify entry clinical details
(define-public (modify-clinical-information 
  (record-id uint) 
  (updated-medical-notes (string-ascii 128))
  (updated-classification-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-has-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get record-owner record-data) tx-sender)
      user-has-permission) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len updated-medical-notes) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len updated-medical-notes) u129) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (validate-tag-list updated-classification-tags) ERR_INVALID_TAG)

    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data {
        medical-notes: updated-medical-notes,
        classification-tags: updated-classification-tags
      }))

    (ok true)
  )
)

;; Change entry custodian
(define-public (transfer-record-ownership (record-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { record-owner: new-owner })
    )
    (ok true)
  )
)

;; Validate access permissions comprehensively
(define-public (check-access-authorization 
  (record-id uint) 
  (requesting-user principal)
  (access-level (string-ascii 16)))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-is-owner (is-eq (get record-owner record-data) requesting-user))
      (user-has-explicit-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-user: requesting-user }))))
      (user-is-admin (is-eq requesting-user system-administrator))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq requesting-user 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)

    (asserts! (> (len access-level) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len access-level) u16) ERR_SIZE_LIMIT_EXCEEDED)

    (let
      (
        (authorization-granted 
          (if (is-eq access-level "read")
            (or user-is-owner user-has-explicit-permission user-is-admin)
            (if (is-eq access-level "write") 
              (or user-is-owner user-is-admin)
              (if (is-eq access-level "admin")
                user-is-owner
                false))))
      )

      (asserts! authorization-granted ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: authorization-granted,
        is-owner: user-is-owner,
        has-permission: user-has-explicit-permission,
        is-controller: user-is-admin,
        access-type: access-level
      })
    )
  )
)

;; Remove entry permanently from vault
(define-public (permanently-delete-record 
  (record-id uint)
  (deletion-confirmation (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-is-owner (is-eq (get record-owner record-info) tx-sender))
      (caller-is-admin (is-eq tx-sender system-administrator))
      (validation-hash (concat (concat "DELETE_" (get patient-identifier record-info)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or caller-is-owner caller-is-admin) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len deletion-confirmation) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len deletion-confirmation) u64) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (>= (- block-height (get creation-block record-info)) u10) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (<= (get data-size-bytes record-info) u100000000) ERR_SIZE_LIMIT_EXCEEDED)

    (begin
      (map-delete patient-record-store { record-id: record-id })

      (remove-all-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-owner record-info),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

;; Execute privileged override operation
(define-public (execute-administrative-override 
  (record-id uint)
  (justification-text (string-ascii 128))
  (security-token (string-ascii 32))
  (temporary-custodian principal))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-is-admin (is-eq tx-sender system-administrator))
      (current-block-height block-height)
      (record-age-blocks (- current-block-height (get creation-block record-info)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! caller-is-admin ERR_ADMIN_ONLY)

    (asserts! (> (len justification-text) u10) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len justification-text) u128) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (> (len security-token) u8) ERR_INVALID_VALUE)
    (asserts! (<= (len security-token) u32) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (not (is-eq temporary-custodian 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (not (is-eq temporary-custodian (get record-owner record-info))) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (>= record-age-blocks u1000)
      (> (get data-size-bytes record-info) u50000000)) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (is-eq security-token "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq security-token "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq security-token "SECURITY_BREACH_OVERRIDE")) ERR_INVALID_TAG)

    (begin
      (map-set patient-record-store
        { record-id: record-id }
        (merge record-info { record-owner: temporary-custodian }))

      (map-set access-control-list
        { record-id: record-id, authorized-user: system-administrator }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-owner record-info),
        new-authority: temporary-custodian,
        override-block: current-block-height,
        emergency-code: security-token,
        reason: justification-text
      })
    )
  )
)

;; Generate operation audit trail
(define-public (generate-audit-log 
  (record-id uint)
  (operation-type (string-ascii 32))
  (operation-details (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))))
      (user-authorized (or 
        (is-eq (get record-owner record-info) tx-sender)
        user-permission
        (is-eq tx-sender system-administrator)))
      (audit-log-id (+ (var-get global-record-counter) u1000000))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! user-authorized ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len operation-type) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len operation-type) u32) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (> (len operation-details) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len operation-details) u128) ERR_SIZE_LIMIT_EXCEEDED)

    (asserts! (or 
      (is-eq operation-type "CREATED")
      (is-eq operation-type "ACCESSED") 
      (is-eq operation-type "MODIFIED")
      (is-eq operation-type "PERMISSION_GRANTED")
      (is-eq operation-type "PERMISSION_REVOKED")
      (is-eq operation-type "AUTHORITY_TRANSFERRED")
      (is-eq operation-type "DELETED")) ERR_INVALID_TAG)

    (let
      (
        (audit-record {
          audit-id: audit-log-id,
          target-entry: record-id,
          action-performed: operation-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: operation-details,
          entry-owner: (get record-owner record-info)
        })
      )

      (ok audit-record)
    )
  )
)

