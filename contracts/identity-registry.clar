;; title: identity-registry
;; version: 1.0.0
;; summary: IDSafe Identity Registry - Core Identity Management for Refugees
;; description: Manages refugee identity records, documents, recovery systems, and identity lifecycle for secure blockchain-based identity verification

;; traits
;;

;; token definitions
;;

;; constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_NOT_AUTHORIZED (err u1000))
(define-constant ERR_IDENTITY_NOT_FOUND (err u1001))
(define-constant ERR_IDENTITY_ALREADY_EXISTS (err u1002))
(define-constant ERR_INVALID_STATUS (err u1003))
(define-constant ERR_IDENTITY_SUSPENDED (err u1004))
(define-constant ERR_RECOVERY_NOT_FOUND (err u1005))
(define-constant ERR_INVALID_RECOVERY_CODE (err u1006))
(define-constant ERR_RECOVERY_EXPIRED (err u1007))
(define-constant ERR_INSUFFICIENT_GUARDIANS (err u1008))
(define-constant ERR_GUARDIAN_ALREADY_EXISTS (err u1009))
(define-constant ERR_DOCUMENT_NOT_FOUND (err u1010))

(define-constant STATUS_ACTIVE "ACTIVE")
(define-constant STATUS_PENDING "PENDING")
(define-constant STATUS_VERIFIED "VERIFIED")
(define-constant STATUS_SUSPENDED "SUSPENDED")
(define-constant STATUS_REVOKED "REVOKED")
(define-constant STATUS_RECOVERY "RECOVERY")

(define-constant DOCUMENT_TYPE_PASSPORT "PASSPORT")
(define-constant DOCUMENT_TYPE_BIRTH_CERT "BIRTH_CERTIFICATE")
(define-constant DOCUMENT_TYPE_EDUCATION "EDUCATION_CERTIFICATE")
(define-constant DOCUMENT_TYPE_MEDICAL "MEDICAL_RECORD")
(define-constant DOCUMENT_TYPE_EMPLOYMENT "EMPLOYMENT_RECORD")
(define-constant DOCUMENT_TYPE_OTHER "OTHER")

(define-constant RECOVERY_EXPIRY_BLOCKS u1440) ;; Approximately 10 days
(define-constant MIN_GUARDIANS u3)
(define-constant MAX_DOCUMENTS_PER_IDENTITY u50)

;; data vars
(define-data-var next-identity-id uint u10000)
(define-data-var total-identities uint u0)
(define-data-var total-verified-identities uint u0)
(define-data-var total-suspended-identities uint u0)
(define-data-var next-document-id uint u20000)
(define-data-var next-recovery-id uint u30000)
(define-data-var contract-paused bool false)

;; data maps
(define-map identities
  { identity-id: uint }
  {
    owner: principal,
    full-name: (string-ascii 100),
    date-of-birth: uint,
    country-of-origin: (string-ascii 50),
    gender: (string-ascii 10),
    status: (string-ascii 20),
    creation-date: uint,
    last-updated: uint,
    verification-level: uint,
    trust-score: uint,
    encrypted-data-hash: (buff 32),
    emergency-contact: (optional principal),
    biometric-hash: (optional (buff 32)),
    notes: (optional (string-ascii 500))
  }
)

(define-map identity-principals
  { principal: principal }
  { identity-id: uint }
)

(define-map identity-documents
  { document-id: uint }
  {
    identity-id: uint,
    document-type: (string-ascii 30),
    document-hash: (buff 32),
    issuer: (string-ascii 100),
    issue-date: uint,
    expiry-date: (optional uint),
    verified: bool,
    verification-date: (optional uint),
    verified-by: (optional principal),
    metadata: (optional (string-ascii 200))
  }
)

(define-map identity-document-index
  { identity-id: uint, document-type: (string-ascii 30) }
  { document-id: uint }
)

(define-map identity-guardians
  { identity-id: uint, guardian: principal }
  {
    added-date: uint,
    guardian-type: (string-ascii 30),
    active: bool,
    contact-info: (optional (string-ascii 200))
  }
)

(define-map recovery-requests
  { recovery-id: uint }
  {
    identity-id: uint,
    requester: principal,
    recovery-code: (buff 32),
    creation-date: uint,
    expiry-date: uint,
    status: (string-ascii 20),
    guardian-approvals: uint,
    required-approvals: uint,
    new-owner: principal
  }
)

(define-map guardian-approvals
  { recovery-id: uint, guardian: principal }
  { approved: bool, approval-date: uint }
)

(define-map authorized-operators
  { operator: principal }
  {
    authorized: bool,
    role: (string-ascii 50),
    authorized-by: principal,
    authorization-date: uint
  }
)

;; public functions

;; Register a new refugee identity
(define-public (register-identity
    (full-name (string-ascii 100))
    (date-of-birth uint)
    (country-of-origin (string-ascii 50))
    (gender (string-ascii 10))
    (encrypted-data-hash (buff 32))
    (emergency-contact (optional principal))
  )
  (let 
    (
      (identity-id (var-get next-identity-id))
      (current-block stacks-block-height)
    )
    ;; Check if contract is paused
    (asserts! (not (var-get contract-paused)) ERR_NOT_AUTHORIZED)
    ;; Check if identity already exists for this principal
    (asserts! (is-none (map-get? identity-principals { principal: tx-sender })) ERR_IDENTITY_ALREADY_EXISTS)
    
    ;; Create identity record
    (map-insert identities
      { identity-id: identity-id }
      {
        owner: tx-sender,
        full-name: full-name,
        date-of-birth: date-of-birth,
        country-of-origin: country-of-origin,
        gender: gender,
        status: STATUS_PENDING,
        creation-date: current-block,
        last-updated: current-block,
        verification-level: u0,
        trust-score: u10,
        encrypted-data-hash: encrypted-data-hash,
        emergency-contact: emergency-contact,
        biometric-hash: none,
        notes: none
      }
    )
    
    ;; Map principal to identity ID
    (map-insert identity-principals
      { principal: tx-sender }
      { identity-id: identity-id }
    )
    
    ;; Update counters
    (var-set next-identity-id (+ identity-id u1))
    (var-set total-identities (+ (var-get total-identities) u1))
    
    (ok identity-id)
  )
)

;; Update identity status (only authorized operators)
(define-public (update-identity-status
    (identity-id uint)
    (new-status (string-ascii 20))
    (notes (optional (string-ascii 500)))
  )
  (let 
    (
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) ERR_IDENTITY_NOT_FOUND))
      (current-block stacks-block-height)
    )
    ;; Check if caller is authorized
    (asserts! (or (is-eq tx-sender CONTRACT_OWNER) (is-authorized-operator tx-sender)) ERR_NOT_AUTHORIZED)
    ;; Validate new status
    (asserts! (is-valid-status new-status) ERR_INVALID_STATUS)
    
    ;; Update identity status
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data {
        status: new-status,
        last-updated: current-block,
        notes: notes
      })
    )
    
    ;; Update counters based on status change
    (update-status-counters (get status identity-data) new-status)
    
    (ok true)
  )
)

;; Add document to identity
(define-public (add-document
    (identity-id uint)
    (document-type (string-ascii 30))
    (document-hash (buff 32))
    (issuer (string-ascii 100))
    (issue-date uint)
    (expiry-date (optional uint))
    (metadata (optional (string-ascii 200)))
  )
  (let 
    (
      (document-id (var-get next-document-id))
      (current-block stacks-block-height)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) ERR_IDENTITY_NOT_FOUND))
    )
    ;; Check if caller is identity owner or authorized operator
    (asserts! (or (is-eq tx-sender (get owner identity-data)) 
                 (is-eq tx-sender CONTRACT_OWNER)
                 (is-authorized-operator tx-sender)) ERR_NOT_AUTHORIZED)
    ;; Validate document type
    (asserts! (is-valid-document-type document-type) ERR_INVALID_STATUS)
    
    ;; Add document
    (map-insert identity-documents
      { document-id: document-id }
      {
        identity-id: identity-id,
        document-type: document-type,
        document-hash: document-hash,
        issuer: issuer,
        issue-date: issue-date,
        expiry-date: expiry-date,
        verified: false,
        verification-date: none,
        verified-by: none,
        metadata: metadata
      }
    )
    
    ;; Index document by identity and type
    (map-set identity-document-index
      { identity-id: identity-id, document-type: document-type }
      { document-id: document-id }
    )
    
    ;; Update document counter
    (var-set next-document-id (+ document-id u1))
    
    (ok document-id)
  )
)

;; Verify document (only authorized operators)
(define-public (verify-document
    (document-id uint)
  )
  (let 
    (
      (document-data (unwrap! (map-get? identity-documents { document-id: document-id }) ERR_DOCUMENT_NOT_FOUND))
      (current-block stacks-block-height)
    )
    ;; Check if caller is authorized
    (asserts! (or (is-eq tx-sender CONTRACT_OWNER) (is-authorized-operator tx-sender)) ERR_NOT_AUTHORIZED)
    
    ;; Update document verification status
    (map-set identity-documents
      { document-id: document-id }
      (merge document-data {
        verified: true,
        verification-date: (some current-block),
        verified-by: (some tx-sender)
      })
    )
    
    (ok true)
  )
)

;; Add guardian to identity
(define-public (add-guardian
    (identity-id uint)
    (guardian principal)
    (guardian-type (string-ascii 30))
    (contact-info (optional (string-ascii 200)))
  )
  (let 
    (
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) ERR_IDENTITY_NOT_FOUND))
      (current-block stacks-block-height)
    )
    ;; Check if caller is identity owner
    (asserts! (is-eq tx-sender (get owner identity-data)) ERR_NOT_AUTHORIZED)
    ;; Check if guardian already exists
    (asserts! (is-none (map-get? identity-guardians { identity-id: identity-id, guardian: guardian })) ERR_GUARDIAN_ALREADY_EXISTS)
    
    ;; Add guardian
    (map-insert identity-guardians
      { identity-id: identity-id, guardian: guardian }
      {
        added-date: current-block,
        guardian-type: guardian-type,
        active: true,
        contact-info: contact-info
      }
    )
    
    (ok true)
  )
)

;; Initiate identity recovery
(define-public (initiate-recovery
    (identity-id uint)
    (recovery-code (buff 32))
    (new-owner principal)
  )
  (let 
    (
      (recovery-id (var-get next-recovery-id))
      (current-block stacks-block-height)
      (expiry-date (+ current-block RECOVERY_EXPIRY_BLOCKS))
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) ERR_IDENTITY_NOT_FOUND))
      (guardian-count (get-guardian-count identity-id))
    )
    ;; Check if sufficient guardians exist
    (asserts! (>= guardian-count MIN_GUARDIANS) ERR_INSUFFICIENT_GUARDIANS)
    
    ;; Create recovery request
    (map-insert recovery-requests
      { recovery-id: recovery-id }
      {
        identity-id: identity-id,
        requester: tx-sender,
        recovery-code: recovery-code,
        creation-date: current-block,
        expiry-date: expiry-date,
        status: STATUS_PENDING,
        guardian-approvals: u0,
        required-approvals: (/ (+ guardian-count u1) u2), ;; Majority required
        new-owner: new-owner
      }
    )
    
    ;; Update recovery counter
    (var-set next-recovery-id (+ recovery-id u1))
    
    (ok recovery-id)
  )
)

;; Guardian approves recovery
(define-public (approve-recovery (recovery-id uint))
  (let 
    (
      (recovery-data (unwrap! (map-get? recovery-requests { recovery-id: recovery-id }) ERR_RECOVERY_NOT_FOUND))
      (current-block stacks-block-height)
      (identity-id (get identity-id recovery-data))
    )
    ;; Check if guardian exists for this identity
    (asserts! (is-some (map-get? identity-guardians { identity-id: identity-id, guardian: tx-sender })) ERR_NOT_AUTHORIZED)
    ;; Check if recovery is still active
    (asserts! (< current-block (get expiry-date recovery-data)) ERR_RECOVERY_EXPIRED)
    ;; Check if guardian hasn't already approved
    (asserts! (is-none (map-get? guardian-approvals { recovery-id: recovery-id, guardian: tx-sender })) ERR_GUARDIAN_ALREADY_EXISTS)
    
    ;; Record guardian approval
    (map-insert guardian-approvals
      { recovery-id: recovery-id, guardian: tx-sender }
      { approved: true, approval-date: current-block }
    )
    
    ;; Update recovery request
    (let 
      (
        (new-approval-count (+ (get guardian-approvals recovery-data) u1))
      )
      (map-set recovery-requests
        { recovery-id: recovery-id }
        (merge recovery-data { guardian-approvals: new-approval-count })
      )
      
      ;; Check if enough approvals to complete recovery
      (if (>= new-approval-count (get required-approvals recovery-data))
        (complete-recovery recovery-id)
        (ok true)
      )
    )
  )
)

;; Update trust score (only authorized operators)
(define-public (update-trust-score
    (identity-id uint)
    (new-score uint)
  )
  (let 
    (
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) ERR_IDENTITY_NOT_FOUND))
      (current-block stacks-block-height)
    )
    ;; Check if caller is authorized
    (asserts! (or (is-eq tx-sender CONTRACT_OWNER) (is-authorized-operator tx-sender)) ERR_NOT_AUTHORIZED)
    ;; Ensure trust score is valid (0-100)
    (asserts! (<= new-score u100) ERR_INVALID_STATUS)
    
    ;; Update trust score
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data {
        trust-score: new-score,
        last-updated: current-block
      })
    )
    
    (ok true)
  )
)

;; Authorize operator (only contract owner)
(define-public (authorize-operator
    (operator principal)
    (role (string-ascii 50))
  )
  (let 
    (
      (current-block stacks-block-height)
    )
    ;; Only contract owner can authorize operators
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    
    (map-set authorized-operators
      { operator: operator }
      {
        authorized: true,
        role: role,
        authorized-by: tx-sender,
        authorization-date: current-block
      }
    )
    
    (ok true)
  )
)

;; Pause/unpause contract (only contract owner)
(define-public (set-contract-paused (paused bool))
  (begin
    ;; Only contract owner can pause
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    
    (var-set contract-paused paused)
    
    (ok paused)
  )
)

;; read only functions

;; Get identity information by ID
(define-read-only (get-identity-info (identity-id uint))
  (map-get? identities { identity-id: identity-id })
)

;; Get identity ID by principal
(define-read-only (get-identity-by-principal (principal-addr principal))
  (map-get? identity-principals { principal: principal-addr })
)

;; Get document information
(define-read-only (get-document-info (document-id uint))
  (map-get? identity-documents { document-id: document-id })
)

;; Get document by identity and type
(define-read-only (get-document-by-type (identity-id uint) (document-type (string-ascii 30)))
  (match (map-get? identity-document-index { identity-id: identity-id, document-type: document-type })
    index-data (map-get? identity-documents { document-id: (get document-id index-data) })
    none
  )
)

;; Check if identity is verified
(define-read-only (is-identity-verified (identity-id uint))
  (match (map-get? identities { identity-id: identity-id })
    identity-data (is-eq (get status identity-data) STATUS_VERIFIED)
    false
  )
)

;; Check if identity is active
(define-read-only (is-identity-active (identity-id uint))
  (match (map-get? identities { identity-id: identity-id })
    identity-data (or (is-eq (get status identity-data) STATUS_ACTIVE)
                     (is-eq (get status identity-data) STATUS_VERIFIED))
    false
  )
)

;; Get identity trust score
(define-read-only (get-trust-score (identity-id uint))
  (match (map-get? identities { identity-id: identity-id })
    identity-data (some (get trust-score identity-data))
    none
  )
)

;; Check if principal is authorized operator
(define-read-only (is-authorized-operator (operator principal))
  (match (map-get? authorized-operators { operator: operator })
    operator-data (get authorized operator-data)
    false
  )
)

;; Get recovery request information
(define-read-only (get-recovery-info (recovery-id uint))
  (map-get? recovery-requests { recovery-id: recovery-id })
)

;; Get total statistics
(define-read-only (get-contract-stats)
  {
    total-identities: (var-get total-identities),
    total-verified: (var-get total-verified-identities),
    total-suspended: (var-get total-suspended-identities),
    contract-paused: (var-get contract-paused)
  }
)

;; Check if contract is paused
(define-read-only (is-contract-paused)
  (var-get contract-paused)
)

;; private functions

;; Validate identity status
(define-private (is-valid-status (status (string-ascii 20)))
  (or
    (is-eq status STATUS_ACTIVE)
    (is-eq status STATUS_PENDING)
    (is-eq status STATUS_VERIFIED)
    (is-eq status STATUS_SUSPENDED)
    (is-eq status STATUS_REVOKED)
    (is-eq status STATUS_RECOVERY)
  )
)

;; Validate document type
(define-private (is-valid-document-type (doc-type (string-ascii 30)))
  (or
    (is-eq doc-type DOCUMENT_TYPE_PASSPORT)
    (is-eq doc-type DOCUMENT_TYPE_BIRTH_CERT)
    (is-eq doc-type DOCUMENT_TYPE_EDUCATION)
    (is-eq doc-type DOCUMENT_TYPE_MEDICAL)
    (is-eq doc-type DOCUMENT_TYPE_EMPLOYMENT)
    (is-eq doc-type DOCUMENT_TYPE_OTHER)
  )
)

;; Update status counters
(define-private (update-status-counters (old-status (string-ascii 20)) (new-status (string-ascii 20)))
  (begin
    ;; Decrement old status counter
    (if (is-eq old-status STATUS_VERIFIED)
      (var-set total-verified-identities (- (var-get total-verified-identities) u1))
      (if (is-eq old-status STATUS_SUSPENDED)
        (var-set total-suspended-identities (- (var-get total-suspended-identities) u1))
        true
      )
    )
    
    ;; Increment new status counter
    (if (is-eq new-status STATUS_VERIFIED)
      (var-set total-verified-identities (+ (var-get total-verified-identities) u1))
      (if (is-eq new-status STATUS_SUSPENDED)
        (var-set total-suspended-identities (+ (var-get total-suspended-identities) u1))
        true
      )
    )
    
    true
  )
)

;; Get guardian count for identity
(define-private (get-guardian-count (identity-id uint))
  ;; Simplified implementation - in practice would iterate through guardians
  MIN_GUARDIANS
)

;; Complete recovery process
(define-private (complete-recovery (recovery-id uint))
  (let 
    (
      (recovery-data (unwrap-panic (map-get? recovery-requests { recovery-id: recovery-id })))
      (identity-id (get identity-id recovery-data))
      (new-owner (get new-owner recovery-data))
      (identity-data (unwrap-panic (map-get? identities { identity-id: identity-id })))
      (current-block stacks-block-height)
    )
    ;; Update identity owner
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data {
        owner: new-owner,
        status: STATUS_ACTIVE,
        last-updated: current-block
      })
    )
    
    ;; Update principal mapping
    (map-delete identity-principals { principal: (get owner identity-data) })
    (map-set identity-principals
      { principal: new-owner }
      { identity-id: identity-id }
    )
    
    ;; Mark recovery as completed
    (map-set recovery-requests
      { recovery-id: recovery-id }
      (merge recovery-data { status: "COMPLETED" })
    )
    
    (ok true)
  )
)
