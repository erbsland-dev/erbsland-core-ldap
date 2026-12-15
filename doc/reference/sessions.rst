.. index::
    single: Sessions and Requests

*********************
Sessions and Requests
*********************

A session or request failure supplies a short summary in ``Error::title()`` and an explanation in
``Error::message()``. A rejected simple bind identifies authentication as the failed step, with guidance
for invalid bind identities and credentials. ``Error::resultCode()`` retains the numeric LDAP result
for programmatic handling.

Interface
=========

.. doxygenclass:: erbsland::ldap::Error
    :members:
.. doxygenenum:: erbsland::ldap::ErrorKind
.. doxygentypedef:: erbsland::ldap::EventFn
.. doxygentypedef:: erbsland::ldap::ReadResultFn
.. doxygenclass:: erbsland::ldap::Request
    :members:
.. doxygentypedef:: erbsland::ldap::RequestErrorFn
.. doxygenclass:: erbsland::ldap::RequestEventEditor
    :members:
.. doxygentypedef:: erbsland::ldap::RequestPtr
.. doxygenclass:: erbsland::ldap::Session
    :members:
.. doxygentypedef:: erbsland::ldap::SessionErrorFn
.. doxygenclass:: erbsland::ldap::SessionEventEditor
    :members:
.. doxygentypedef:: erbsland::ldap::SessionPtr
