"""Typed application layer between an untrusted UI and the Nova engine.

Nothing here executes anything, opens a database, reads a credential or touches
a hypervisor. It defines only the contract: inbound typed commands and outbound
read-only DTOs. The service that binds them to the engine arrives in a later
step.
"""
