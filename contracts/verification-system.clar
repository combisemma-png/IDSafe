;; title: verification-system
;; version: 1.0.0
;; summary: IDSafe Verification System - Credential and Identity Verification Management
;; description: Manages verification authorities, credential validation, trust scoring, and audit trails for refugee identity verification

;; traits
;;

;; token definitions
;;

;; constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_NOT_AUTHORIZED (err u2000))
(define-constant ERR_AUTHORITY_NOT_FOUND (err u2001))
(define-constant ERR_AUTHORITY_ALREADY_EXISTS (err u2002))
(define-constant ERR_VERIFICATION_NOT_FOUND (err u2003))
(define-constant ERR_IDENTITY_NOT_FOUND (err u2004))
(define-constant ERR_INVALID_TRUST_SCORE (err u2005))
(define-constant ERR_INVALID_VERIFICATION_TYPE (err u2006))
(define-constant ERR_AUTHORITY_SUSPENDED (err u2007))
(define-constant ERR_VERIFICATION_EXPIRED (err u2008))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u2009))
(define-constant ERR_INVALID_AUTHORITY_TYPE (err u2010))

(define-constant AUTHORITY_TYPE_GOVERNMENT "GOVERNMENT")
(define-constant AUTHORITY_TYPE_NGO "NGO")
(define-constant AUTHORITY_TYPE_EDUCATIONAL "EDUCATIONAL")
(define-constant AUTHORITY_TYPE_MEDICAL "MEDICAL")
(define-constant AUTHORITY_TYPE_PROFESSIONAL "PROFESSIONAL")
(define-constant AUTHORITY_TYPE_COMMUNITY "COMMUNITY")

(define-constant VERIFICATION_TYPE_IDENTITY "IDENTITY")
(define-constant VERIFICATION_TYPE_EDUCATION "EDUCATION")
(define-constant VERIFICATION_TYPE_MEDICAL "MEDICAL")
(define-constant VERIFICATION_TYPE_EMPLOYMENT "EMPLOYMENT")
(define-constant VERIFICATION_TYPE_RESIDENCE "RESIDENCE")
(define-constant VERIFICATION_TYPE_BIOMETRIC "BIOMETRIC")

(define-constant VERIFICATION_STATUS_PENDING "PENDING")
(define-constant VERIFICATION_STATUS_VERIFIED "VERIFIED")
(define-constant VERIFICATION_STATUS_REJECTED "REJECTED")
(define-constant VERIFICATION_STATUS_EXPIRED "EXPIRED")
(define-constant VERIFICATION_STATUS_REVOKED "REVOKED")

(define-constant CREDENTIAL_STATUS_ACTIVE "ACTIVE")
(define-constant CREDENTIAL_STATUS_EXPIRED "EXPIRED")
(define-constant CREDENTIAL_STATUS_REVOKED "REVOKED")
(define-constant CREDENTIAL_STATUS_SUSPENDED "SUSPENDED")

(define-constant MIN_TRUST_SCORE u0)
(define-constant MAX_TRUST_SCORE u100)
(define-constant DEFAULT_VERIFICATION_VALIDITY_BLOCKS u52560) ;; Approximately 1 year
(define-constant MIN_AUTHORITY_TRUST_SCORE u50)

;; data vars
(define-data-var next-authority-id uint u5000)
(define-data-var next-verification-id uint u60000)
(define-data-var next-credential-id uint u70000)
(define-data-var total-authorities uint u0)
(define-data-var total-active-authorities uint u0)
(define-data-var total-verifications uint u0)
(define-data-var total-verified-identities uint u0)
(define-data-var contract-paused bool false)

;; data maps
(define-map verification-authorities
  { authority-id: uint }
  {
    name: (string-ascii 150),
    authority-type: (string-ascii 30),
    country: (string-ascii 50),
    contact-info: (string-ascii 300),
    authorized-by: principal,
    registration-date: uint,
    trust-score: uint,
    verification-count: uint,
    active: bool,
    accreditation-info: (optional (string-ascii 500)),
    specializations: (string-ascii 200),
    public-key: (optional (buff 33))
  }
)

(define-map authority-principals
  { principal: principal }
  { authority-id: uint }
)

(define-map identity-verifications
  { verification-id: uint }
  {
    identity-id: uint,
    authority-id: uint,
    verification-type: (string-ascii 30),
    verification-date: uint,
    expiry-date: uint,
    status: (string-ascii 20),
    trust-score-awarded: uint,
    evidence-hash: (buff 32),
    verification-notes: (optional (string-ascii 1000)),
    digital-signature: (optional (buff 65)),
    revocation-reason: (optional (string-ascii 500)),
    revocation-date: (optional uint)
  }
)

(define-map identity-verification-index
  { identity-id: uint, verification-type: (string-ascii 30) }
  { verification-id: uint }
)

(define-map verification-credentials
  { credential-id: uint }
  {
    identity-id: uint,
    authority-id: uint,
    credential-type: (string-ascii 50),
    credential-hash: (buff 32),
    issue-date: uint,
    expiry-date: uint,
    status: (string-ascii 20),
    issuer-signature: (buff 65),
    metadata: (optional (string-ascii 500))
  }
)

(define-map trust-network
  { authority-1: uint, authority-2: uint }
  {
    trust-level: uint,
    established-date: uint,
    mutual-trust: bool,
    endorsement-count: uint
  }
)

(define-map verification-audit-log
  { log-id: uint }
  {
    verification-id: uint,
    action: (string-ascii 50),
    actor: principal,
    timestamp: uint,
    previous-status: (optional (string-ascii 20)),
    new-status: (optional (string-ascii 20)),
    notes: (optional (string-ascii 1000))
  }
)

(define-map identity-trust-scores
  { identity-id: uint }
  {
    base-trust-score: uint,
    verification-bonus: uint,
    total-verifications: uint,
    last-updated: uint,
    calculated-score: uint
  }
)

(define-data-var next-log-id uint u80000)

;; public functions

;; Register verification authority
(define-public (register-authority
    (name (string-ascii 150))
    (authority-type (string-ascii 30))
    (country (string-ascii 50))
    (contact-info (string-ascii 300))
    (specializations (string-ascii 200))
    (accreditation-info (optional (string-ascii 500)))
    (public-key (optional (buff 33)))
  )
  (let 
    (
      (authority-id (var-get next-authority-id))
      (current-block stacks-block-height)
    )
    ;; Check if contract is paused
    (asserts! (not (var-get contract-paused)) ERR_NOT_AUTHORIZED)
    ;; Only contract owner can register authorities initially
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    ;; Validate authority type
    (asserts! (is-valid-authority-type authority-type) ERR_INVALID_AUTHORITY_TYPE)
    ;; Check if authority already exists for this principal
    (asserts! (is-none (map-get? authority-principals { principal: tx-sender })) ERR_AUTHORITY_ALREADY_EXISTS)
    
    ;; Create authority record
    (map-insert verification-authorities
      { authority-id: authority-id }
      {
        name: name,
        authority-type: authority-type,
        country: country,
        contact-info: contact-info,
        authorized-by: CONTRACT_OWNER,
        registration-date: current-block,
        trust-score: u75, ;; Default trust score for new authorities
        verification-count: u0,
        active: true,
        accreditation-info: accreditation-info,
        specializations: specializations,
        public-key: public-key
      }
    )
    
    ;; Map principal to authority ID
    (map-insert authority-principals
      { principal: tx-sender }
      { authority-id: authority-id }
    )
    
    ;; Update counters
    (var-set next-authority-id (+ authority-id u1))
    (var-set total-authorities (+ (var-get total-authorities) u1))
    (var-set total-active-authorities (+ (var-get total-active-authorities) u1))
    
    (ok authority-id)
  )
)

;; Submit identity verification
(define-public (submit-verification
    (identity-id uint)
    (verification-type (string-ascii 30))
    (evidence-hash (buff 32))
    (trust-score-awarded uint)
    (verification-notes (optional (string-ascii 1000)))
    (digital-signature (optional (buff 65)))
  )
  (let 
    (
      (verification-id (var-get next-verification-id))
      (current-block stacks-block-height)
      (expiry-date (+ current-block DEFAULT_VERIFICATION_VALIDITY_BLOCKS))
      (authority-info (unwrap! (get-authority-by-principal tx-sender) ERR_NOT_AUTHORIZED))
      (authority-id (get authority-id authority-info))
      (authority-data (unwrap! (map-get? verification-authorities { authority-id: authority-id }) ERR_AUTHORITY_NOT_FOUND))
    )
    ;; Check if authority is active
    (asserts! (get active authority-data) ERR_AUTHORITY_SUSPENDED)
    ;; Validate verification type
    (asserts! (is-valid-verification-type verification-type) ERR_INVALID_VERIFICATION_TYPE)
    ;; Validate trust score
    (asserts! (and (>= trust-score-awarded MIN_TRUST_SCORE) (<= trust-score-awarded MAX_TRUST_SCORE)) ERR_INVALID_TRUST_SCORE)
    ;; Check authority trust score meets minimum
    (asserts! (>= (get trust-score authority-data) MIN_AUTHORITY_TRUST_SCORE) ERR_NOT_AUTHORIZED)
    
    ;; Create verification record
    (map-insert identity-verifications
      { verification-id: verification-id }
      {
        identity-id: identity-id,
        authority-id: authority-id,
        verification-type: verification-type,
        verification-date: current-block,
        expiry-date: expiry-date,
        status: VERIFICATION_STATUS_VERIFIED,
        trust-score-awarded: trust-score-awarded,
        evidence-hash: evidence-hash,
        verification-notes: verification-notes,
        digital-signature: digital-signature,
        revocation-reason: none,
        revocation-date: none
      }
    )
    
    ;; Index verification by identity and type
    (map-set identity-verification-index
      { identity-id: identity-id, verification-type: verification-type }
      { verification-id: verification-id }
    )
    
    ;; Update authority verification count
    (map-set verification-authorities
      { authority-id: authority-id }
      (merge authority-data { verification-count: (+ (get verification-count authority-data) u1) })
    )
    
    ;; Update identity trust score
    (update-identity-trust-score identity-id trust-score-awarded)
    
    ;; Create audit log entry
    (create-audit-log-entry verification-id "VERIFICATION_SUBMITTED" tx-sender none (some VERIFICATION_STATUS_VERIFIED) verification-notes)
    
    ;; Update counters
    (var-set next-verification-id (+ verification-id u1))
    (var-set total-verifications (+ (var-get total-verifications) u1))
    (var-set total-verified-identities (+ (var-get total-verified-identities) u1))
    
    (ok verification-id)
  )
)

;; Issue credential
(define-public (issue-credential
    (identity-id uint)
    (credential-type (string-ascii 50))
    (credential-hash (buff 32))
    (validity-blocks uint)
    (issuer-signature (buff 65))
    (metadata (optional (string-ascii 500)))
  )
  (let 
    (
      (credential-id (var-get next-credential-id))
      (current-block stacks-block-height)
      (expiry-date (+ current-block validity-blocks))
      (authority-info (unwrap! (get-authority-by-principal tx-sender) ERR_NOT_AUTHORIZED))
      (authority-id (get authority-id authority-info))
      (authority-data (unwrap! (map-get? verification-authorities { authority-id: authority-id }) ERR_AUTHORITY_NOT_FOUND))
    )
    ;; Check if authority is active
    (asserts! (get active authority-data) ERR_AUTHORITY_SUSPENDED)
    ;; Check authority trust score meets minimum
    (asserts! (>= (get trust-score authority-data) MIN_AUTHORITY_TRUST_SCORE) ERR_NOT_AUTHORIZED)
    
    ;; Create credential record
    (map-insert verification-credentials
      { credential-id: credential-id }
      {
        identity-id: identity-id,
        authority-id: authority-id,
        credential-type: credential-type,
        credential-hash: credential-hash,
        issue-date: current-block,
        expiry-date: expiry-date,
        status: CREDENTIAL_STATUS_ACTIVE,
        issuer-signature: issuer-signature,
        metadata: metadata
      }
    )
    
    ;; Update credential counter
    (var-set next-credential-id (+ credential-id u1))
    
    (ok credential-id)
  )
)

;; Revoke verification
(define-public (revoke-verification
    (verification-id uint)
    (revocation-reason (string-ascii 500))
  )
  (let 
    (
      (verification-data (unwrap! (map-get? identity-verifications { verification-id: verification-id }) ERR_VERIFICATION_NOT_FOUND))
      (current-block stacks-block-height)
      (authority-info (unwrap! (get-authority-by-principal tx-sender) ERR_NOT_AUTHORIZED))
      (authority-id (get authority-id authority-info))
    )
    ;; Check if caller is the issuing authority or contract owner
    (asserts! (or (is-eq (get authority-id verification-data) authority-id)
                 (is-eq tx-sender CONTRACT_OWNER)) ERR_NOT_AUTHORIZED)
    
    ;; Update verification status
    (map-set identity-verifications
      { verification-id: verification-id }
      (merge verification-data {
        status: VERIFICATION_STATUS_REVOKED,
        revocation-reason: (some revocation-reason),
        revocation-date: (some current-block)
      })
    )
    
    ;; Create audit log entry
    (create-audit-log-entry verification-id "VERIFICATION_REVOKED" tx-sender 
                          (some (get status verification-data)) 
                          (some VERIFICATION_STATUS_REVOKED) 
                          (some revocation-reason))
    
    ;; Adjust identity trust score if needed
    (adjust-identity-trust-score (get identity-id verification-data) (get trust-score-awarded verification-data) false)
    
    (ok true)
  )
)

;; Update authority trust score (only contract owner)
(define-public (update-authority-trust-score
    (authority-id uint)
    (new-trust-score uint)
  )
  (let 
    (
      (authority-data (unwrap! (map-get? verification-authorities { authority-id: authority-id }) ERR_AUTHORITY_NOT_FOUND))
    )
    ;; Only contract owner can update authority trust scores
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    ;; Validate trust score range
    (asserts! (and (>= new-trust-score MIN_TRUST_SCORE) (<= new-trust-score MAX_TRUST_SCORE)) ERR_INVALID_TRUST_SCORE)
    
    ;; Update authority trust score
    (map-set verification-authorities
      { authority-id: authority-id }
      (merge authority-data { trust-score: new-trust-score })
    )
    
    ;; If trust score falls below minimum, deactivate authority
    (if (< new-trust-score MIN_AUTHORITY_TRUST_SCORE)
      (suspend-authority authority-id)
      (ok true)
    )
  )
)

;; Establish trust relationship between authorities
(define-public (establish-trust-relationship
    (other-authority-id uint)
    (trust-level uint)
  )
  (let 
    (
      (authority-info (unwrap! (get-authority-by-principal tx-sender) ERR_NOT_AUTHORIZED))
      (authority-id (get authority-id authority-info))
      (current-block stacks-block-height)
    )
    ;; Validate trust level
    (asserts! (<= trust-level MAX_TRUST_SCORE) ERR_INVALID_TRUST_SCORE)
    ;; Check other authority exists and is active
    (asserts! (is-authority-active other-authority-id) ERR_AUTHORITY_NOT_FOUND)
    
    ;; Create trust relationship
    (map-set trust-network
      { authority-1: authority-id, authority-2: other-authority-id }
      {
        trust-level: trust-level,
        established-date: current-block,
        mutual-trust: false,
        endorsement-count: u1
      }
    )
    
    (ok true)
  )
)

;; Suspend authority (only contract owner)
(define-public (suspend-authority (authority-id uint))
  (let 
    (
      (authority-data (unwrap! (map-get? verification-authorities { authority-id: authority-id }) ERR_AUTHORITY_NOT_FOUND))
    )
    ;; Only contract owner can suspend authorities
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    
    ;; Update authority status
    (map-set verification-authorities
      { authority-id: authority-id }
      (merge authority-data { active: false })
    )
    
    ;; Update active authority counter
    (if (get active authority-data)
      (var-set total-active-authorities (- (var-get total-active-authorities) u1))
      true
    )
    
    (ok true)
  )
)

;; Reactivate authority (only contract owner)
(define-public (reactivate-authority (authority-id uint))
  (let 
    (
      (authority-data (unwrap! (map-get? verification-authorities { authority-id: authority-id }) ERR_AUTHORITY_NOT_FOUND))
    )
    ;; Only contract owner can reactivate authorities
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    ;; Check trust score meets minimum
    (asserts! (>= (get trust-score authority-data) MIN_AUTHORITY_TRUST_SCORE) ERR_INVALID_TRUST_SCORE)
    
    ;; Update authority status
    (map-set verification-authorities
      { authority-id: authority-id }
      (merge authority-data { active: true })
    )
    
    ;; Update active authority counter
    (if (not (get active authority-data))
      (var-set total-active-authorities (+ (var-get total-active-authorities) u1))
      true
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

;; Get authority information
(define-read-only (get-authority-info (authority-id uint))
  (map-get? verification-authorities { authority-id: authority-id })
)

;; Get authority by principal
(define-read-only (get-authority-by-principal (principal-addr principal))
  (map-get? authority-principals { principal: principal-addr })
)

;; Get verification information
(define-read-only (get-verification-info (verification-id uint))
  (map-get? identity-verifications { verification-id: verification-id })
)

;; Get verification by identity and type
(define-read-only (get-verification-by-type (identity-id uint) (verification-type (string-ascii 30)))
  (match (map-get? identity-verification-index { identity-id: identity-id, verification-type: verification-type })
    index-data (map-get? identity-verifications { verification-id: (get verification-id index-data) })
    none
  )
)

;; Get credential information
(define-read-only (get-credential-info (credential-id uint))
  (map-get? verification-credentials { credential-id: credential-id })
)

;; Check if verification is valid
(define-read-only (is-verification-valid (verification-id uint))
  (match (map-get? identity-verifications { verification-id: verification-id })
    verification-data (and 
                      (is-eq (get status verification-data) VERIFICATION_STATUS_VERIFIED)
                      (> (get expiry-date verification-data) stacks-block-height))
    false
  )
)

;; Check if authority is active
(define-read-only (is-authority-active (authority-id uint))
  (match (map-get? verification-authorities { authority-id: authority-id })
    authority-data (get active authority-data)
    false
  )
)

;; Get identity trust score
(define-read-only (get-identity-trust-score (identity-id uint))
  (match (map-get? identity-trust-scores { identity-id: identity-id })
    trust-data (some (get calculated-score trust-data))
    (some u0)
  )
)

;; Get trust relationship
(define-read-only (get-trust-relationship (authority-1 uint) (authority-2 uint))
  (map-get? trust-network { authority-1: authority-1, authority-2: authority-2 })
)

;; Get verification statistics
(define-read-only (get-verification-stats)
  {
    total-authorities: (var-get total-authorities),
    total-active-authorities: (var-get total-active-authorities),
    total-verifications: (var-get total-verifications),
    total-verified-identities: (var-get total-verified-identities),
    contract-paused: (var-get contract-paused)
  }
)

;; Check if contract is paused
(define-read-only (is-contract-paused)
  (var-get contract-paused)
)

;; private functions

;; Validate authority type
(define-private (is-valid-authority-type (auth-type (string-ascii 30)))
  (or
    (is-eq auth-type AUTHORITY_TYPE_GOVERNMENT)
    (is-eq auth-type AUTHORITY_TYPE_NGO)
    (is-eq auth-type AUTHORITY_TYPE_EDUCATIONAL)
    (is-eq auth-type AUTHORITY_TYPE_MEDICAL)
    (is-eq auth-type AUTHORITY_TYPE_PROFESSIONAL)
    (is-eq auth-type AUTHORITY_TYPE_COMMUNITY)
  )
)

;; Validate verification type
(define-private (is-valid-verification-type (verif-type (string-ascii 30)))
  (or
    (is-eq verif-type VERIFICATION_TYPE_IDENTITY)
    (is-eq verif-type VERIFICATION_TYPE_EDUCATION)
    (is-eq verif-type VERIFICATION_TYPE_MEDICAL)
    (is-eq verif-type VERIFICATION_TYPE_EMPLOYMENT)
    (is-eq verif-type VERIFICATION_TYPE_RESIDENCE)
    (is-eq verif-type VERIFICATION_TYPE_BIOMETRIC)
  )
)

;; Update identity trust score
(define-private (update-identity-trust-score (identity-id uint) (score-bonus uint))
  (let 
    (
      (current-trust (default-to 
        { base-trust-score: u10, verification-bonus: u0, total-verifications: u0, last-updated: u0, calculated-score: u10 }
        (map-get? identity-trust-scores { identity-id: identity-id })
      ))
      (new-verification-count (+ (get total-verifications current-trust) u1))
      (new-bonus (+ (get verification-bonus current-trust) score-bonus))
      (new-calculated-score (if (<= (+ (get base-trust-score current-trust) new-bonus) MAX_TRUST_SCORE)
                              (+ (get base-trust-score current-trust) new-bonus)
                              MAX_TRUST_SCORE))
    )
    (map-set identity-trust-scores
      { identity-id: identity-id }
      {
        base-trust-score: (get base-trust-score current-trust),
        verification-bonus: new-bonus,
        total-verifications: new-verification-count,
        last-updated: stacks-block-height,
        calculated-score: new-calculated-score
      }
    )
    true
  )
)

;; Adjust identity trust score (for revocations)
(define-private (adjust-identity-trust-score (identity-id uint) (score-adjustment uint) (is-bonus bool))
  (match (map-get? identity-trust-scores { identity-id: identity-id })
    current-trust
      (let 
        (
          (new-bonus (if is-bonus
                       (+ (get verification-bonus current-trust) score-adjustment)
                       (if (>= (get verification-bonus current-trust) score-adjustment)
                         (- (get verification-bonus current-trust) score-adjustment)
                         u0
                       )
                     ))
          (new-calculated-score (if (<= (+ (get base-trust-score current-trust) new-bonus) MAX_TRUST_SCORE)
                                  (+ (get base-trust-score current-trust) new-bonus)
                                  MAX_TRUST_SCORE))
        )
        (map-set identity-trust-scores
          { identity-id: identity-id }
          (merge current-trust {
            verification-bonus: new-bonus,
            last-updated: stacks-block-height,
            calculated-score: new-calculated-score
          })
        )
        true
      )
    false
  )
)

;; Create audit log entry
(define-private (create-audit-log-entry
    (verification-id uint)
    (action (string-ascii 50))
    (actor principal)
    (previous-status (optional (string-ascii 20)))
    (new-status (optional (string-ascii 20)))
    (notes (optional (string-ascii 1000)))
  )
  (let 
    (
      (log-id (var-get next-log-id))
    )
    (map-insert verification-audit-log
      { log-id: log-id }
      {
        verification-id: verification-id,
        action: action,
        actor: actor,
        timestamp: stacks-block-height,
        previous-status: previous-status,
        new-status: new-status,
        notes: notes
      }
    )
    
    (var-set next-log-id (+ log-id u1))
    true
  )
)
