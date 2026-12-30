#!/usr/bin/env python3
"""Lays down all waves of a suite once, before the first of them, and begins one wave after the other.

`begin` writes the campaign into a new directory. `next` begins the first wave that has not begun yet
and prints its number and its groups, or nothing if all have begun. A wave that has begun is never begun
again, whether it came to its end or not.
"""

import argparse
import sys
from pathlib import Path

from isolation_evidence import SUITES, Campaign, NoCampaign
from isolation_rehearsal import driver_of


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("what", choices=("begin", "next"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--suite", choices=tuple(SUITES), default="cd")
    args = parser.parse_args()
    driver = driver_of(args.suite)
    try:
        if args.what == "begin":
            print(Campaign.begin(args.suite, args.directory, driver).id)
            return
        campaign = Campaign.read(args.directory)
        if (campaign.suite, campaign.driver) != (args.suite, driver):
            raise NoCampaign(f"the campaign is of {campaign.suite} and {campaign.driver}")
        begun = campaign.begun(args.directory)
        for wave in campaign.waves:
            if wave not in begun:
                print(wave, *campaign.begin_wave(args.directory, wave))
                return
    except (NoCampaign, FileExistsError) as error:
        sys.exit(f"{type(error).__name__}: {error}")


if __name__ == "__main__":
    main()
