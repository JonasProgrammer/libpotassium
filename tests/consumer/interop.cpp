// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

#include <sodium.h>

import potassium;

int main()
{
    potassium::init();
    return sodium_init() < 0;
}
