(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-invalid-status (err u102))

(define-map audit-clients
  { client-id: uint }
  {
    facility: principal,
    facility-name: (string-ascii 100),
    certification-type: (string-ascii 100),
    audit-scheduling-status: (string-ascii 50),
    inspection-status: (string-ascii 50),
    corrective-action-status: (string-ascii 50),
    certification-status: (string-ascii 50),
    active: bool
  }
)

(define-map audit-schedules
  { client-id: uint }
  {
    audit-date: uint,
    auditor: (optional principal),
    audit-type: (string-ascii 50),
    scope: (string-ascii 256),
    confirmed: bool
  }
)

(define-map inspection-findings
  { client-id: uint, finding-id: uint }
  {
    category: (string-ascii 100),
    severity: (string-ascii 20),
    description: (string-ascii 256),
    inspection-date: uint,
    requires-corrective-action: bool
  }
)

(define-map corrective-actions
  { client-id: uint, action-id: uint }
  {
    finding-id: uint,
    action-plan: (string-ascii 256),
    responsible-party: (string-ascii 100),
    target-completion-date: uint,
    completion-status: (string-ascii 50),
    verification-status: (string-ascii 50)
  }
)

(define-map certifications
  { client-id: uint }
  {
    certification-body: (string-ascii 100),
    issue-date: uint,
    expiration-date: uint,
    certificate-number: (string-ascii 100),
    status: (string-ascii 50)
  }
)

(define-data-var client-nonce uint u0)

(define-public (register-audit-client (facility principal) (facility-name (string-ascii 100)) (cert-type (string-ascii 100)))
  (let ((client-id (+ (var-get client-nonce) u1)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set audit-clients
      { client-id: client-id }
      {
        facility: facility,
        facility-name: facility-name,
        certification-type: cert-type,
        audit-scheduling-status: "pending",
        inspection-status: "not-started",
        corrective-action-status: "not-applicable",
        certification-status: "in-progress",
        active: true
      }
    )
    (var-set client-nonce client-id)
    (ok client-id)
  )
)

(define-public (schedule-audit (client-id uint) (audit-date uint) (audit-type (string-ascii 50)) (scope (string-ascii 256)))
  (let ((client (unwrap! (map-get? audit-clients { client-id: client-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set audit-schedules
      { client-id: client-id }
      {
        audit-date: audit-date,
        auditor: (some tx-sender),
        audit-type: audit-type,
        scope: scope,
        confirmed: true
      }
    )
    (ok (map-set audit-clients
      { client-id: client-id }
      (merge client { audit-scheduling-status: "scheduled" })
    ))
  )
)

(define-public (record-finding (client-id uint) (finding-id uint) (category (string-ascii 100)) (severity (string-ascii 20)) (description (string-ascii 256)) (requires-action bool))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-some (map-get? audit-clients { client-id: client-id })) err-not-found)
    (ok (map-set inspection-findings
      { client-id: client-id, finding-id: finding-id }
      {
        category: category,
        severity: severity,
        description: description,
        inspection-date: stacks-block-height,
        requires-corrective-action: requires-action
      }
    ))
  )
)

(define-public (create-corrective-action (client-id uint) (action-id uint) (finding-id uint) (action-plan (string-ascii 256)) (responsible-party (string-ascii 100)) (target-date uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-some (map-get? audit-clients { client-id: client-id })) err-not-found)
    (ok (map-set corrective-actions
      { client-id: client-id, action-id: action-id }
      {
        finding-id: finding-id,
        action-plan: action-plan,
        responsible-party: responsible-party,
        target-completion-date: target-date,
        completion-status: "in-progress",
        verification-status: "pending"
      }
    ))
  )
)

(define-public (update-corrective-action-status (client-id uint) (action-id uint) (completion-status (string-ascii 50)) (verification-status (string-ascii 50)))
  (let ((action (unwrap! (map-get? corrective-actions { client-id: client-id, action-id: action-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set corrective-actions
      { client-id: client-id, action-id: action-id }
      (merge action {
        completion-status: completion-status,
        verification-status: verification-status
      })
    ))
  )
)

(define-public (issue-certification (client-id uint) (cert-body (string-ascii 100)) (cert-number (string-ascii 100)) (expiration-date uint))
  (let ((client (unwrap! (map-get? audit-clients { client-id: client-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set certifications
      { client-id: client-id }
      {
        certification-body: cert-body,
        issue-date: stacks-block-height,
        expiration-date: expiration-date,
        certificate-number: cert-number,
        status: "active"
      }
    )
    (ok (map-set audit-clients
      { client-id: client-id }
      (merge client { certification-status: "certified" })
    ))
  )
)

(define-public (update-client-status (client-id uint) (audit-status (string-ascii 50)) (inspection-status (string-ascii 50)) (corrective-status (string-ascii 50)) (cert-status (string-ascii 50)))
  (let ((client (unwrap! (map-get? audit-clients { client-id: client-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set audit-clients
      { client-id: client-id }
      (merge client {
        audit-scheduling-status: audit-status,
        inspection-status: inspection-status,
        corrective-action-status: corrective-status,
        certification-status: cert-status
      })
    ))
  )
)

(define-read-only (get-client (client-id uint))
  (ok (map-get? audit-clients { client-id: client-id }))
)

(define-read-only (get-audit-schedule (client-id uint))
  (ok (map-get? audit-schedules { client-id: client-id }))
)

(define-read-only (get-finding (client-id uint) (finding-id uint))
  (ok (map-get? inspection-findings { client-id: client-id, finding-id: finding-id }))
)

(define-read-only (get-corrective-action (client-id uint) (action-id uint))
  (ok (map-get? corrective-actions { client-id: client-id, action-id: action-id }))
)

(define-read-only (get-certification (client-id uint))
  (ok (map-get? certifications { client-id: client-id }))
)

(define-read-only (get-client-count)
  (ok (var-get client-nonce))
)
