**Breaking: the public time types in `migration` are `jiff::Timestamp` and `jiff::SignedDuration`.** Saved plans and results still load: durations stay `[seconds, nanoseconds]` and instants stay RFC 3339. Times in migration manifests and reports are written in jiff's form (`Z` suffix).

