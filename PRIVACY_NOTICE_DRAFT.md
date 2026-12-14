# Patient Portal Privacy Notice Deployment Template Draft

**Unpublished English template for the deployment operator and legal review.** A Portal deployment may be run by any organization or person. Each operator must complete this notice for its own service before publication. Development and evaluation use remains limited to made-up information until the deployment's privacy, security and operational approvals are complete. Translations and links from the service must wait for approval of the English notice.

Effective date: **[TO COMPLETE]**

Connected clinic or record provider, where applicable: **[NAME, ADDRESS AND ROLE, OR EXPLAIN THAT NONE IS CONNECTED]**

Portal operator: **[ACTUAL ORGANIZATION OR PERSON RUNNING THIS DEPLOYMENT, NAME AND ADDRESS]**

Privacy contact: **[NAME OR ROLE, EMAIL, PHONE AND POSTAL ADDRESS]**

Software publisher, hosting and support organizations: **[NAMES AND ACTUAL RESPONSIBILITIES; IDENTIFY WHERE ONE PARTY HAS MULTIPLE ROLES]**

Portal address: **[PUBLIC ADDRESS]**

## What this service does

This notice applies to **[SERVICE NAME AND ADDRESS]**, operated by **[OPERATOR]**. Complete each feature description below for this deployment and remove descriptions of services it does not offer. References to clinic services apply where a clinic is connected; they do not identify the operator.

The portal helps you use services offered by your clinic, such as activating an account, signing in, obtaining passwords for encrypted clinic emails, and linking a supported myCarlos app to receive documents. Features depend on what your clinic has enabled. **[OPERATOR TO CONFIRM THE FEATURES OFFERED, INCLUDING ANY APPOINTMENT, DOCUMENT OR NOTIFICATION SERVICES.]**

Where a clinic is connected, it chooses what information to send and keeps its own clinical record. The portal is a separate service. Its operator may be a clinic, another organization or a person. Supplying the software, operating the service, hosting it and providing care may involve different parties. **[IDENTIFY EACH ORGANIZATION AND ITS RESPONSIBILITIES, INCLUDING ANY OTHER CONNECTED HEALTH RECORD SYSTEM.]**

## Information used for accounts and services

The portal processes information you or authorized clinic staff provide to identify you, manage access and deliver the requested service. Depending on the feature, this includes:

- Your username, email address, phone number, clinic and patient identifiers, account status and contact changes.
- Information used to match an invitation, such as your email, date of birth and health card details. Verification records and encrypted data needed to deliver invitations or other messages may be retained.
- Protected password-verification values, sessions, verification challenges, recovery requests and their outcomes. Your password is stored as a verification hash rather than a readable password.
- Information about linked devices, including public keys, identifiers, a device label and approval or removal status, the time the device last checked in, and the fingerprint (a 64-character code, not a document or a name) of the latest point in its vault's history that the device reported, with the time it reported it (the portal does not record the device's address, software or what it asked for; you and your clinic can see when the device last checked in, and your clinic's system can also see the fingerprint), along with document-delivery and receipt records.
- Information needed for any other enabled clinic service. **[DESCRIBE THE ACTUAL SERVICE AND THE INFORMATION IT USES.]**

These records support identity checks, delivery, recovery, security and the operation of your clinic's service. **[CLINIC AND LEGAL REVIEW TO CONFIRM PURPOSES, APPLICABLE AUTHORITY OR CONSENT ARRANGEMENTS, AND ANY OTHER USES OR DISCLOSURES.]** Providing information for an account does not by itself authorize every possible use of your health information.

## Signing in and messages

Browser sessions and security cookies help keep you signed in and protect account actions. The browser also stores a language preference. Session and verification records help the portal recognize authorized access, expire access and investigate failures. Use a private device where possible and sign out on a shared device.

The service can send verification codes, account notices and reset links through its configured email or SMS services. Those providers receive your address or number and the message they must deliver. Email and SMS can expose information through mailboxes, shared devices, notification previews and provider records. A reset link or code can grant access, so do not share it.

The portal can hold encrypted copies of passwords used to open clinic email attachments and reveal them after authorized access. This differs from the encryption used for myCarlos delivery packages. **[IDENTIFY THE EMAIL AND SMS PROVIDERS, COUNTRIES OF PROCESSING, MESSAGE CONTENT, AND HOW LONG THEY KEEP DELIVERY RECORDS.]**

## Payment requests

Where enabled, clinic staff can ask you to pay an invoice. The portal holds only the request: an amount due, the part of it that is tax, a fixed reason (an uninsured service, a form or note, a missed appointment, or other), a due date, a random reference that only the clinic's record system can match to an invoice, and its status (sent, read, paid, withdrawn or expired). It holds no description of the care or invoice number. The portal records which staff member sent the request and, if someone withdraws it, who did so. You can read the request under Messages together with the clinic's own instructions for paying. **The portal does not take a payment, a card number or a bank detail.** The clinic marks the request paid once it has recorded your payment, and the portal keeps that status and the times it changed. A request, its audit history and any backup copy can outlast removal from your Messages. **[CLINIC TO CONFIRM THE PAYMENT INSTRUCTIONS IT SHOWS, WHO MAY SEND REQUESTS, AND ANY SEPARATE NOTICE FOR AN EMAIL "MESSAGE WAITING" NOTICE IF ONE IS ADDED.]**

## Encrypted delivery to myCarlos

Where enabled, the clinic sends a separate package encrypted for each approved device. The portal holds the sealed package for pickup and does not hold the device's private key needed to open it. The receiving app checks the package and sends a receipt after filing it.

This encryption does not hide the entire relationship from the portal. The portal handles your account and routing information, device identifiers, package sizes, times, delivery status, cryptographic fingerprints and receipts. Some receipt information supports checking delivery and the receiving vault's history. Clinical titles and document contents are inside the sealed package; account, security and routing records are separate.

Accepted receipts or removal of a linked device cause waiting package contents to be removed from the active mailbox. Waiting packages become unavailable for pickup at the time set when the package was sent, which is no later than the end of the clinic's hold period (7 to 90 days, 30 days by default), no later than the time the receiving device app has said it can keep a package, and no later than seven days after creation for a device app that has not said it can keep a package longer. **[OPERATOR TO CONFIRM WHO SETS THE HOLD PERIOD FOR THIS DEPLOYMENT AND ITS VALUE.]** Removing expired package contents from active storage depends on the service's cleanup operation. Delivery metadata, receipts, security records and backups have separate retention arrangements. **[OPERATOR TO CONFIRM THAT MAILBOX EXPIRY AND CLEANUP ARE ENABLED AND OPERATED, AND COMPLETE THE RETENTION DETAILS BELOW.]** Removing a device or package does not delete the clinic's record or a copy already received by myCarlos.

If document notifications are offered, an external delivery service may receive a device destination and a generic notice. **[ONLY INCLUDE AN ENABLED NOTIFICATION SERVICE AFTER CONFIRMING ITS PROVIDER, DESTINATION DATA, MESSAGE CONTENT AND LOCATION.]** A notification is separate from delivery of the encrypted document.

## Connection information and security records

The service and its hosting infrastructure process connection information such as internet addresses, request times, routes, response status and security outcomes. Some application records use protected references to addresses. Proxy, hosting and provider records may contain additional connection information.

The portal keeps an audit history of account and security actions, access to protected information, delivery and relevant staff or system actions. These records can identify an account, clinic, staff member or linked device and show when actions occurred. They are used to operate the service and investigate incidents. Encryption of delivery packages does not make these records anonymous.

**[IDENTIFY HOSTING, DATABASE, MONITORING AND SUPPORT PROVIDERS; PROCESSING AND BACKUP LOCATIONS; AUTHORIZED ACCESS; ANY CROSS BORDER PROCESSING; AND ANY ANALYTICS OR OTHER TRACKING.]** Do not assume that a software project's defaults establish this deployment's practices.

## How long information is kept

Different records have different lifetimes. Ending a session, expiring a code or removing a waiting package does not delete an account, security history, delivery receipt or clinic record. Some expired operational records require scheduled cleanup. Backups and retained audit copies can outlast removal from the active service.

**[COMPLETE AN APPROVED SCHEDULE FOR: ACCOUNTS AND CLOSED ACCOUNTS; INVITATIONS; SESSIONS, CODES AND RESET RECORDS; EMAIL PASSWORD RECORDS; QUEUED MESSAGES; PAYMENT REQUESTS AND RECEIPTS; MAILBOX CONTENTS, METADATA AND RECEIPTS; AUDIT AND INFRASTRUCTURE LOGS; BACKUPS AND AUDIT EXPORTS. STATE THE PERIOD OR CRITERIA, WHO APPROVES EXCEPTIONS, AND WHAT HAPPENS AFTER RESTORATION.]**

Software retention defaults are not a statement of a legal minimum. **[CLINIC AND LEGAL REVIEW TO CONFIRM ANY REQUIRED RETENTION OR LIMITS ON DELETION.]**

## Your choices and questions

Use the available account controls to update contact details, change your password, sign out and manage linked devices. Removing access does not necessarily erase retained information. Downloaded files, emails and copies saved in other applications are also subject to those applications' storage and sharing settings.

Contact **[PRIVACY CONTACT AND REQUEST METHOD]** to ask what information is held, request access or correction, discuss representatives or account closure, and ask about deletion, restrictions or other rights that apply to you. Contact the clinic to correct its clinical record. The response will depend on the information, applicable requirements and the clinic's approved process; this notice does not promise deletion of every copy.

For an urgent concern about account access or a message sent to the wrong person, use **[SECURE SUPPORT OR INCIDENT CONTACT]**. **[LEGAL REVIEW TO COMPLETE: IDENTITY CHECKS FOR REQUESTS, RESPONSE PROCESS, COMPLAINT ROUTE AND RELEVANT AUTHORITY, NOTICE OF MATERIAL CHANGES.]** Use the agreed secure channel when sending health information for support.
