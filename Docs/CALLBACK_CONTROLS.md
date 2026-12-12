# Callback and launch controls

These fixtures exercise observable behavior. Their own exit status is a fixture check, not proof that a sensor recorded the behavior.

| Control | Performed action | Expected sensor distinction |
| --- | --- | --- |
| Benign WNF update | Create and update a state with an ordinary image-backed subscriber | No remote private-callback execution finding |
| Remote WNF callback | Write a callback pointer into a suspended child subscription, then update the state | Record the exact cross-process write and an observed child callback call/return before claiming execution |
| Image-backed GUI callback | Invoke ordinary window-enumeration callbacks | No private-memory callback finding |
| Private GUI callback | Allocate executable private code and invoke it via window enumeration and a timer | Distinguish executed private code from a pointer merely passed to an API |
| Indirect syscall chain | Execute a controlled syscall-based injection sequence | Attribute each stage to the observed actor, target and call site |
| APC library load | Queue a loader APC and wait for the child module to become visible | Queuing is a staged action; a module observation is separate evidence |
| Exception exit | Raise a noncontinuable exception with queued Windows Error Reporting | Record the target's actual exception exit without an interactive report window extending the capture |

The original WNF and GUI source controls passed four positive/negative runs in the integrated Blackbird environment. That result does not validate this public branch's separately assembled baseline, every Windows build, or a general false-positive rate. Audit expectations and environment-specific run evidence are maintained in the private extended suite.
