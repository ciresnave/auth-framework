**WS-Federation assertion time parsing is more consistent.** Time bounds are now also read from
`SubjectConfirmationData` and from namespace-prefixed attributes, the narrowest window applies, and
input whose root element is not an `Assertion` is rejected.
