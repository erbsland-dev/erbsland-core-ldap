***************
LDAP Query Tool
***************

The ``erbsland-ldap-query`` test executable builds with ``ERBSLAND_LDAP_ENABLE_TESTS``. Put the command
before its options. Use an empty DN to read the root DSE.

.. code-block:: shell

    erbsland-ldap-query get --endpoint dc.example.org:636 -a defaultNamingContext ''
    erbsland-ldap-query search --endpoint dc.example.org:636 --scope subtree \
        --filter '(&(objectClass=person)(sn=Lake))' -a cn -a mail 'DC=example,DC=org'
    erbsland-ldap-query search --host dc.example.org --filter-attribute cn --equal 'Lake, Ada' 'DC=example,DC=org'

Multiple DNs or search bases run concurrently on a single session. Results appear in argument order. Use
``--help`` after the command for its options. Results use LDIF with terminal colors when stdout is interactive.
Redirected stdout contains plain LDIF. Partial results remain on stdout when a read fails. Errors use stderr
and a nonzero exit status.

LDAPS verifies the destination with Core's TLS 1.3 client. The default profile uses system trust. A custom
configuration can supply a Core TLS profile and an LDAP connection section.

.. code-block:: elcl

    [LDAP]
    Endpoint: "dc.example.org:636"
    TLS Profile: "tls/directory"

    *[TLS.Client]
    Label: "tls/directory"
    Trust Anchors File: "directory-ca.pem"

Use ``--config directory.elcl`` to load the file. If the file supplies only TLS profiles, provide the LDAP connection
options on the command line.

For simple bind use ``--bind-user`` with a DN or an identity the directory accepts. The interactive tool prompts with
masked input. For scripts, ``--password-stdin`` reads one line. In test environments,
``--unsafe-password <password>`` accepts plaintext that can appear in shell history or process arguments.
