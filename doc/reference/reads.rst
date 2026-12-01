.. index::
    single: Directory Reads

***************
Directory Reads
***************

Attribute Values
================

``Value::toString()`` returns the exact payload of every present value as a Core string.
An empty attribute value yields an empty string. A missing value yields an empty optional and
``toStringOrThrow()`` raises ``ParseError``. Use ``isEncodingValid()`` when a field requires valid UTF-8, or
``raw()`` to retrieve its original bytes. Integer and boolean accessors accept the LDAP spellings for those types.

Interface
=========

.. doxygenclass:: erbsland::ldap::Attribute
    :members:
.. doxygenclass:: erbsland::ldap::Filter
    :members:
.. doxygenclass:: erbsland::ldap::GetOptions
    :members:
.. doxygenclass:: erbsland::ldap::Object
    :members:
.. doxygentypedef:: erbsland::ldap::ObjectPtr
.. doxygenclass:: erbsland::ldap::Path
    :members:
.. doxygenclass:: erbsland::ldap::ReadResult
    :members:
.. doxygentypedef:: erbsland::ldap::ReadResultPtr
.. doxygenclass:: erbsland::ldap::SearchOptions
    :members:
.. doxygenenum:: erbsland::ldap::SearchScope
.. doxygenclass:: erbsland::ldap::Value
    :members:
