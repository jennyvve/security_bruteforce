#!/bin/env python3
from hashlib import sha256

from multiprocessing import Pool

from csv import reader
from csv import DictReader

from argparse import ArgumentParser
from argparse import ArgumentTypeError

from itertools import product

__all__ = []


from string import ascii_lowercase
from string import printable


passwords_to_try_lv4 = [
    "Margrave",
    "Whalebones",
    "Muskroots",
    "Atmometry",
    "Fourdriniers",
    "Porrecting",
    "Pericynthions",
    "Misfeasors",
    "Histiology",
    "Parochin",
    "Knockwurst",
    "Rubeolar",
    "Ensampling",
    "Plugless",
    "Cornerback",
    "Grapplers",
    "Coronachs",
    "Waughted",
    "Catarhine",
    "Skidpans",
    "Fleshmongers",
    "Provenance",
    "Trollied",
    "Selaginellas",
    "Creepages",
    "Humectated",
    "Cercopids",
    "Unproclaimed",
    "Bourtrees",
    "Thalamic",
    "Inerasably",
    "Panspermatist",
    "Reheatings",
    "Changeless",
    "Karabiners",
    "Nonexempt",
    "Hypoplasties",
    "Shirtier",
    "Stablenesses",
    "Eavesdrop",
    "Recommittal",
    "Parrotier",
    "Obtemperates",
    "Preprimaries",
    "Freebooting",
    "Biggetiest",
    "Reaffixing",
    "Alcoholisms",
    "Cartwheels",
    "Underreported",
]


def check_level(value: int):
    """
    Check whether value falls within the level range.
    """
    l = int(value)
    if l < 1 or l > 5:
        raise ArgumentTypeError("%s is an invalid level value" % value)
    return l


def level1(file_reader: DictReader) -> None:
    """
    Bruteforce Level 1 Corp. Password is an pin, thus only integer values.
    The size is absolute 4.
    The amount of tries per user is: 10^4 = 10000.
    """

    def try_user(in_username: str, in_hash: str) -> str:
        for i in range(0, 10000):
            password = str(i).zfill(4)
            bf_hash = sha256(password.encode("utf8"))
            if bf_hash.hexdigest() == in_hash:
                return f"{in_username},{password}"

    next(file_reader)  # skip header
    for row in file_reader:
        print(try_user(row[0], row[1]))


def level2_try_user(in_username: str, in_hash: str) -> tuple:
    """
    Helper function for level 2, finds password for a single username.
    """
    for i in range(3, 6):
        for a in product(ascii_lowercase, repeat=i):
            password = "".join(a)
            bf_hash = sha256(password.encode("utf8"))
            if bf_hash.hexdigest() == in_hash:
                return (in_username, password)

    return ()


def level2(file_reader: DictReader) -> None:
    """
    Bruteforce Level 2 Second-Hand Shop (wow thats sad).
    password is between and including 3 and 5 characters, only lowercase letters.
    The amount of tries per user is:
        len 3: 26^3
        len 4: 26^4
        len 5: 26^5
        total = 12.355.928 tries.
    """

    next(file_reader)  # skip header
    pool_args = [(x[0], x[1]) for x in file_reader]

    with Pool() as p:
        ret = p.starmap(level2_try_user, pool_args)
        for r in ret:
            print(f"{r[0]},{r[1]}")


def level3_try_user(in_username: str, in_salt: str, in_hash: str) -> str:
    """
    Helper function for level 3, finds password for a single username.
    """

    for i in range(3, 6):
        for a in product(ascii_lowercase, repeat=i):
            password = "".join(a)
            se = in_salt.encode("utf8")
            pe = password.encode("utf8")
            bf_hash = sha256(pe + se)
            if bf_hash.hexdigest() == in_hash:
                return f"{in_username},{password}"

    return ""


def level3(file_reader: DictReader) -> None:
    """
    Docstring for level3
    The password has the same criteria as level2, but here the password is salted.
    Tried to concat the salt to the password in some ways, password + salt worked.
    Actually the same amount of tries as level2: total = 12,355,928 tries. The salt
    does not influence the amount of tries.
    """

    next(file_reader)  # skip header
    pool_args = [(x[0], x[1], x[2]) for x in file_reader]

    with Pool() as p:
        ret = p.starmap(level3_try_user, pool_args)
        print("\n".join(ret))


def level4_try_user(in_username: str, in_hash: str) -> str:
    """
    Helper function for level 4, finds password for a single username.
    """
    for i in range(1, 5):
        for a in product(passwords_to_try_lv4, repeat=i):
            password = "".join(a)
            pe = password.encode("utf8")
            bf_hash = sha256(pe)
            if bf_hash.hexdigest() == in_hash:
                return f"{in_username},{password}"

    return ""


def level4(file_reader: DictReader) -> None:
    """
    The password has strong requirements, 30 characters long, can contain upper and lowercase characters.
    A simple bruteforce approach like the levels before is now impossible, (26^2)^30 = 7.9140881e+84
    possible passwords per users we have to try. By trying different permutations of concatenations of
    the provided list of strings we find a password.
    Amount of tries per user:
        All strings in the provided list are at least 8 characters long, therefor we only need to concat 4
        of them maximal. The list is 50 words long, we try password containing 1 to 4 of the words, so:
          50^1 + 50^2 + 50^3 + 50^4 = 6.377.550 tries per user.
    """

    next(file_reader)  # skip header
    pool_args = [(x[0], x[1]) for x in file_reader]

    with Pool() as p:
        ret = p.starmap(level4_try_user, pool_args)
        print("\n".join(ret))


def level5_try_user(in_username: str, in_prev_hash: str, in_hash: str) -> str:
    """
    Helper function for level 5, finds password for a single username.
    """
    _, prev_password = level2_try_user(in_username, in_prev_hash)

    for i in range(1, 4):
        for a in product(printable, repeat=i):
            fix = "".join(a)
            password = prev_password + fix
            pe = password.encode("utf8")
            bf_hash = sha256(pe)
            if bf_hash.hexdigest() == in_hash:
                return f"{in_username},{password}"

    return ""


def level5(file_reader: DictReader) -> None:
    """
    The password has strong requirements, so a simple bruteforce approach is not possible.
    Luckily the users are human and thus will pick a new password in an unsafe manner.
    We concat the previous password with a string of 1 to 3 length, containing any of
    the printable ASCII characters, and with this find the new passwords.

    First we find the previous password from level two;
        total level 2 = 12.355.928 tries.
    Then we try to concat it with string of 1 to 3 length, which could be all printable ascii characters (length 100):
        100^1 + 100^2 + 100^3 = 1.010.100
    So total level 5 = 12.355.928 + 1.010.100 = 13.366.028 tries per user.
    """

    next(file_reader)  # skip header
    pool_args = [(x[0], x[1], x[2]) for x in file_reader]

    with Pool() as p:
        ret = p.starmap(level5_try_user, pool_args)
        print("\n".join(ret))


if __name__ == "__main__":
    level_dispatch = {
        1: level1,
        2: level2,
        3: level3,
        4: level4,
        5: level5,
    }

    parser = ArgumentParser(
        prog="ProgramName",
        description="What the program does",
        epilog="Text at the bottom of help",
    )

    parser.add_argument("level", type=check_level)
    parser.add_argument("file_password", type=str)
    args = parser.parse_args()

    with open(args.file_password, newline="", encoding="utf8") as file:
        file_reader = reader(file, delimiter=",")
        level_dispatch[args.level](file_reader)
