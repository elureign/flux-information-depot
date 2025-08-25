;; flux-information-depot
;; Facilitates encrypted data preservation with granular permission controls and authorized professional verification

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Protocol Configuration - Response Codes and System Limits
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Authorization Failure Constants
(define-constant UNAUTHORIZED_OWNER_ACCESS (err u300))     ;; Owner privileges required for operation
(define-constant INVALID_PROFESSIONAL_CERT (err u306))     ;; Professional certification validation failed
(define-constant PERMISSION_DENIED_ACCESS (err u308))      ;; Access permission validation failed
(define-constant INVALID_TAG_CONFIGURATION (err u307))     ;; Tag configuration parameters invalid

;; Input Validation Error Constants
(define-constant INVALID_SIZE_PARAMETERS (err u304))       ;; Size parameter validation failed
(define-constant RECORD_NOT_FOUND_ERROR (err u301))        ;; Target record does not exist
(define-constant DUPLICATE_RECORD_ERROR (err u302))        ;; Record already exists in system
(define-constant INVALID_LABEL_FORMAT (err u303))          ;; Label format validation failed
(define-constant AUTHENTICATION_FAILURE (err u305))        ;; Authentication process failed

;; Administrative Control Configuration
(define-constant vault-administrator tx-sender)            ;; Primary administrative authority

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Data Architecture and Storage Systems
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Permission Management Infrastructure
(define-map access-permission-registry
  { record-key: uint, authorized-principal: principal }    ;; Record and principal mapping
  { permission-granted: bool }                             ;; Permission status indicator
)

;; System Metrics and Counters
(define-data-var total-records-counter uint u0)            ;; System-wide record counter

;; Primary Information Storage Framework
(define-map quantum-data-vault
  { record-key: uint }                                      ;; Unique record identification key
  {
    entity-label: (string-ascii 64),                        ;; Entity identification label
    professional-principal: principal,                      ;; Authorized professional identity
    data-size-bytes: uint,                                  ;; Data size in bytes
    registration-block: uint,                               ;; Block height at registration
    metadata-notes: (string-ascii 128),                     ;; Associated metadata information
    category-tags: (list 10 (string-ascii 32))             ;; Categorical classification tags
  }
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Internal Validation and Helper Functions
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Tag Collection Validation Function
(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)                    ;; Minimum one tag required
    (<= (len tag-list) u10)                  ;; Maximum ten tags allowed
    (is-eq (len (filter validate-single-tag tag-list)) (len tag-list)) ;; All tags valid
  )
)

;; Record Existence Verification Function
(define-private (record-exists-check? (record-key uint))
  (is-some (map-get? quantum-data-vault { record-key: record-key }))
)

;; Professional Authority Verification Function
(define-private (verify-professional-authority? (record-key uint) (professional-identity principal))
  (match (map-get? quantum-data-vault { record-key: record-key })
    record-info (is-eq (get professional-principal record-info) professional-identity)
    false
  )
)

;; Data Size Retrieval Function
(define-private (get-record-size (record-key uint))
  (default-to u0
    (get data-size-bytes
      (map-get? quantum-data-vault { record-key: record-key })
    )
  )
)

;; Individual Tag Validation Function
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)                         ;; Non-empty tag requirement
    (< (len tag) u33)                        ;; Maximum tag length constraint
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Public Protocol Interface - Record Management Operations
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Record Update and Modification Function
(define-public (update-vault-record 
  (record-key uint)                                    ;; Target record identifier
  (updated-entity-label (string-ascii 64))             ;; New entity label
  (updated-data-size uint)                            ;; New data size
  (updated-metadata-notes (string-ascii 128))         ;; New metadata information
  (updated-category-tags (list 10 (string-ascii 32))) ;; New category tags
)
  (let
    (
      (existing-record (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    ;; Comprehensive authorization and validation checks
    (asserts! (record-exists-check? record-key) RECORD_NOT_FOUND_ERROR)
    (asserts! (is-eq (get professional-principal existing-record) tx-sender) AUTHENTICATION_FAILURE)

    (asserts! (> (len updated-entity-label) u0) INVALID_LABEL_FORMAT)
    (asserts! (< (len updated-entity-label) u65) INVALID_LABEL_FORMAT)

    (asserts! (> updated-data-size u0) INVALID_SIZE_PARAMETERS)
    (asserts! (< updated-data-size u1000000000) INVALID_SIZE_PARAMETERS)

    (asserts! (> (len updated-metadata-notes) u0) INVALID_LABEL_FORMAT)
    (asserts! (< (len updated-metadata-notes) u129) INVALID_LABEL_FORMAT)

    (asserts! (validate-tag-collection updated-category-tags) INVALID_TAG_CONFIGURATION)

    ;; Execute record update operation
    (map-set quantum-data-vault
      { record-key: record-key }
      (merge existing-record { 
        entity-label: updated-entity-label, 
        data-size-bytes: updated-data-size, 
        metadata-notes: updated-metadata-notes, 
        category-tags: updated-category-tags 
      })
    )
    (ok true)
  )
)

;; New Record Registration Function
(define-public (create-vault-record 
  (entity-label (string-ascii 64))                ;; Entity identification information
  (data-size-bytes uint)                         ;; Size of data in bytes
  (metadata-notes (string-ascii 128))            ;; Metadata and notes
  (category-tags (list 10 (string-ascii 32)))    ;; Classification tag collection
)
  (let
    (
      (new-record-key (+ (var-get total-records-counter) u1))  ;; Generate unique key
    )
    ;; Input parameter validation sequence
    (asserts! (> (len entity-label) u0) INVALID_LABEL_FORMAT)              ;; Non-empty entity label
    (asserts! (< (len entity-label) u65) INVALID_LABEL_FORMAT)             ;; Entity label length constraint

    (asserts! (> data-size-bytes u0) INVALID_SIZE_PARAMETERS)              ;; Positive size required
    (asserts! (< data-size-bytes u1000000000) INVALID_SIZE_PARAMETERS)     ;; Reasonable size limit

    (asserts! (> (len metadata-notes) u0) INVALID_LABEL_FORMAT)            ;; Non-empty metadata required
    (asserts! (< (len metadata-notes) u129) INVALID_LABEL_FORMAT)          ;; Metadata length constraint

    (asserts! (validate-tag-collection category-tags) INVALID_TAG_CONFIGURATION) ;; Valid tag collection

    ;; Create new record entry in vault
    (map-insert quantum-data-vault
      { record-key: new-record-key }
      {
        entity-label: entity-label,
        professional-principal: tx-sender,            ;; Current transaction sender as professional
        data-size-bytes: data-size-bytes,
        registration-block: block-height,             ;; Current block height as timestamp
        metadata-notes: metadata-notes,
        category-tags: category-tags
      }
    )

    ;; Establish access permission for creator
    (map-insert access-permission-registry
      { record-key: new-record-key, authorized-principal: tx-sender }
      { permission-granted: true }
    )

    ;; Update system record counter
    (var-set total-records-counter new-record-key)
    (ok new-record-key)                               ;; Return new record identifier
  )
)

;; Professional Authority Transfer Function
(define-public (transfer-professional-authority (record-key uint) (new-professional-principal principal))
  (let
    (
      (existing-record (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    ;; Authorization validation checks
    (asserts! (record-exists-check? record-key) RECORD_NOT_FOUND_ERROR)
    (asserts! (is-eq (get professional-principal existing-record) tx-sender) AUTHENTICATION_FAILURE)

    ;; Execute professional authority transfer
    (map-set quantum-data-vault
      { record-key: record-key }
      (merge existing-record { professional-principal: new-professional-principal })
    )
    (ok true)
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Public Protocol Interface - Information Query Operations
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; System Statistics Retrieval Function
(define-public (get-total-vault-records)
  (ok (var-get total-records-counter))
)

;; Record Category Tags Retrieval Function
(define-public (get-record-categories (record-key uint))
  (let
    (
      (record-info (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    (ok (get category-tags record-info))
  )
)

;; Record Professional Authority Retrieval Function
(define-public (get-record-professional (record-key uint))
  (let
    (
      (record-info (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    (ok (get professional-principal record-info))
  )
)

;; Record Registration Block Retrieval Function
(define-public (get-record-registration-block (record-key uint))
  (let
    (
      (record-info (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    (ok (get registration-block record-info))
  )
)

;; Record Data Size Retrieval Function
(define-public (get-record-data-size (record-key uint))
  (let
    (
      (record-info (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    (ok (get data-size-bytes record-info))
  )
)

;; Record Metadata Notes Retrieval Function
(define-public (get-record-metadata (record-key uint))
  (let
    (
      (record-info (unwrap! (map-get? quantum-data-vault { record-key: record-key }) RECORD_NOT_FOUND_ERROR))
    )
    (ok (get metadata-notes record-info))
  )
)

;; Access Permission Verification Function
(define-public (check-access-permission (record-key uint) (authorized-principal principal))
  (let
    (
      (permission-info (unwrap! (map-get? access-permission-registry { record-key: record-key, authorized-principal: authorized-principal }) PERMISSION_DENIED_ACCESS))
    )
    (ok (get permission-granted permission-info))
  )
)

