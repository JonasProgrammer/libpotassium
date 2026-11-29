# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

file(READ "${HEADER}" CONTENT)

string(REPLACE
        "image/x-icon"
        "image/svg+xml"
        CONTENT "${CONTENT}"
)

file(WRITE "${HEADER}" "${CONTENT}")
