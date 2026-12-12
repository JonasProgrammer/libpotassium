// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

import potassium.contrib.noise;
import potassium.core;

namespace noise = potassium::contrib::noise;

int main()
{
    potassium::init();
    auto initiator = noise::start_initiator<noise::protocol<noise::nn>>({});
}
