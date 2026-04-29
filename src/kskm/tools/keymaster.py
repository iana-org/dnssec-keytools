"""
Key master utility.

Tool to create and delete keys as well as perform a key inventory.
"""

# Possible future enhancements:
#
# pass in label, or generate it from current time (like old tool)
# set CKA_ID
# add option to identify HSM if multiple are configured
# add option to specify slot, instead of just picking the first one
# DNSKEY flags as option? Affects generated label.
# Allow choosing RSA exponent? As of now, this will default to 65537.

import argparse
import logging
import os
import sys
from argparse import Namespace as ArgsType
from typing import NoReturn

from PyKCS11 import PyKCS11Error

from kskm.common.config import ConfigurationError, KSKMConfig, get_config
from kskm.common.data import AlgorithmDNSSEC, FlagsDNSKEY
from kskm.common.dnssec import public_key_to_dnssec_key
from kskm.common.ecdsa_utils import algorithm_to_curve, is_algorithm_ecdsa
from kskm.common.logging import get_logger
from kskm.common.rsa_utils import is_algorithm_rsa
from kskm.common.wordlist import pgp_wordlist
from kskm.keymaster.delete import key_delete
from kskm.keymaster.inventory import DNSRecords, key_inventory
from kskm.keymaster.keygen import generate_ec_key, generate_rsa_key
from kskm.misc.hsm import KSKM_P11, KeyType, init_pkcs11_modules
from kskm.tools import EXIT_CODES
from kskm.version import __verbose_version__

SUPPORTED_ALGORITHMS = [str(x.name) for x in KeyType]
SUPPORTED_SIZES = [1536, 2048, 3072, 4096]
SUPPORTED_CURVES = ["secp256r1", "secp384r1"]


def keygen(
    args: argparse.Namespace,
    config: KSKMConfig,
    p11modules: KSKM_P11,
    logger: logging.Logger,
) -> bool:
    """Generate new signing key."""
    logger.info("Generate key")
    flags = FlagsDNSKEY.ZONE.value | FlagsDNSKEY.SEP.value
    dnssec_alg = AlgorithmDNSSEC[args.key_alg]
    if is_algorithm_rsa(dnssec_alg):
        if args.key_size is None:
            raise argparse.ArgumentError(args.key_size, "RSA key generation requires key size")
        p11key = generate_rsa_key(flags, args.key_size, p11modules, label=args.key_label)
    elif is_algorithm_ecdsa(dnssec_alg):
        crv = algorithm_to_curve(dnssec_alg)
        p11key = generate_ec_key(flags, crv, p11modules, label=args.key_label)
    else:
        raise ValueError(f"Unknown key algorithm {repr(args.key_alg)}")

    if not p11key or not p11key.public_key:
        raise RuntimeError("No public key returned by key generation")

    # Calculate the DNSSEC key tag of the new key and look for a collision in the configuration
    key_tags: list[int] = []
    _key = public_key_to_dnssec_key(
        public_key=p11key.public_key,
        key_identifier=p11key.label,
        algorithm=AlgorithmDNSSEC[args.key_alg],
        flags=FlagsDNSKEY.SEP.value | FlagsDNSKEY.ZONE.value,
        ttl=config.ksk_policy.ttl,
    )
    logger.info(
        f"Generated key {p11key.label} has key tag {_key.key_tag} for algorithm={_key.algorithm}, "
        f"flags=0x{_key.flags:x}"
    )
    key_tags += [_key.key_tag]
    _revoked_key = public_key_to_dnssec_key(
        public_key=p11key.public_key,
        key_identifier=p11key.label,
        algorithm=AlgorithmDNSSEC[args.key_alg],
        flags=FlagsDNSKEY.SEP.value | FlagsDNSKEY.ZONE.value | FlagsDNSKEY.REVOKE.value,
        ttl=config.ksk_policy.ttl,
    )
    logger.info(
        f"Generated key {p11key.label} has key tag {_revoked_key.key_tag} with the REVOKE bit set "
        f"(flags 0x{_revoked_key.flags:x})"
    )
    key_tags += [_revoked_key.key_tag]

    for ksk in config.ksk_keys.values():
        if ksk.key_tag in key_tags:
            logger.error(
                f"Generated key {p11key.label} has key tags {key_tags} matching " f"KSK key in configuration: {ksk}"
            )
            raise RuntimeError("Key tag collision detected")

    dns = DNSRecords.from_key(_key)
    _formatted = "\n".join(dns.format(indent=4, max_length=100))

    logger.info(f"DNS records for generated key:\n" f"{_formatted}\n")
    logger.info(f"DS digest as PGP words:\n>> {' '.join(pgp_wordlist(dns.ds.digest))}")

    return True


def keydel(
    args: argparse.Namespace,
    config: KSKMConfig,
    p11modules: KSKM_P11,
    logger: logging.Logger,
) -> bool:
    """Delete signing key."""
    logger.info("Delete signing key")
    key_delete(args.key_label, p11modules, args.force)
    return True


def inventory(
    args: argparse.Namespace,
    config: KSKMConfig,
    p11modules: KSKM_P11,
    logger: logging.Logger,
) -> bool:
    """Show HSM inventory."""
    logger.info("Show HSM inventory")
    inv = key_inventory(p11modules, config, args.dns)
    inv_str = "\n".join(inv)
    logger.info(f"Key inventory:\n{inv_str}")

    return True


def parse_args(arguments: list[str]) -> ArgsType | None:
    """
    Parse command line arguments.
    """
    parser = argparse.ArgumentParser(
        description=f"Keymaster {__verbose_version__}",
        add_help=True,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument(
        "--config",
        dest="config",
        metavar="CFGFILE",
        type=str,
        default="ksrsigner.yaml",
        help="Path to the KSR signer configuration file",
    )
    parser.add_argument(
        "--hsm",
        dest="hsm",
        metavar="HSM",
        type=str,
        help="HSM to operate on",
    )
    parser.add_argument(
        "--debug",
        dest="debug",
        action="store_true",
        default=False,
        help="Enable debug operation",
    )

    subparsers = parser.add_subparsers()

    parser_inventory = subparsers.add_parser("inventory")
    parser_inventory.set_defaults(func=inventory)

    parser_inventory.add_argument(
        "--dns",
        dest="dns",
        action="store_true",
        default=False,
        help="Print DNS records for keys found",
    )

    parser_keygen = subparsers.add_parser("keygen")
    parser_keygen.set_defaults(func=keygen)

    # Make a list of DNSSEC algorithms we allow generating keys for. RSASHA1 is obsoleted.
    valid_algorithms = [
        x.name for x in AlgorithmDNSSEC if x.name != "RSASHA1" and (is_algorithm_rsa(x) or is_algorithm_ecdsa(x))
    ]
    parser_keygen.add_argument(
        "--label",
        dest="key_label",
        metavar="LABEL",
        type=str,
        required=False,
        help="Key label",
    )
    parser_keygen.add_argument(
        "--algorithm",
        dest="key_alg",
        metavar="ALGORITHM",
        type=str,
        choices=valid_algorithms,
        required=True,
        help="DNSSEC Key algorithm",
    )
    parser_keygen.add_argument(
        "--size",
        dest="key_size",
        metavar="BITS",
        type=int,
        choices=SUPPORTED_SIZES,
        required=False,
        help="Key size",
    )
    parser_keygen.add_argument(
        "--curve",
        dest="key_crv",
        metavar="CURVE",
        type=str,
        choices=SUPPORTED_CURVES,
        required=False,
        help="Key curve",
    )

    parser_keydel = subparsers.add_parser("keydelete")
    parser_keydel.set_defaults(func=keydel)
    parser_keydel.add_argument(
        "--label",
        dest="key_label",
        metavar="LABEL",
        type=str,
        required=True,
        help="Key label",
    )
    parser_keydel.add_argument(
        "--force",
        dest="force",
        action="store_true",
        default=False,
        help="Don't ask for confirmation",
    )

    args = parser.parse_args(args=arguments)
    try:
        _ = args.func
    except AttributeError:
        parser.print_help()
        return None

    return args


def keymaster(logger: logging.Logger, args: ArgsType, config: KSKMConfig) -> EXIT_CODES:
    #
    # Initialise PKCS#11 modules (HSMs)
    #
    try:
        p11modules = init_pkcs11_modules(config, name=args.hsm, rw_session=True)
    except Exception as e:
        logger.critical("HSM initialisation error: %s", str(e))
        return EXIT_CODES.fatal

    if len(p11modules) <= 0:
        logger.critical("No HSM configured")
        return EXIT_CODES.fatal

    try:
        res = args.func(args, config, p11modules, logger)
        return EXIT_CODES.success if res is True else EXIT_CODES.fatal
    except PyKCS11Error as exc:
        logger.critical(str(exc))

    return EXIT_CODES.fatal


def main(progname: str, arguments: list[str]) -> EXIT_CODES:
    """Main function."""

    args = parse_args(arguments)
    if not args:
        return EXIT_CODES.fatal

    logger = get_logger(progname=progname, debug=args.debug, syslog=False, filelog=True).getChild(__name__)

    try:
        config = get_config(args.config)
    except FileNotFoundError as exc:
        logger.critical(str(exc))
        return EXIT_CODES.fatal
    except ConfigurationError as exc:
        logger = logging.getLogger("configuration")
        for message in str(exc).splitlines():
            logger.critical(message)
        return EXIT_CODES.config

    return keymaster(logger=logger, args=args, config=config)


def script_entrypoint() -> NoReturn:
    """Script entrypoint for this tool"""
    try:
        progname = os.path.basename(sys.argv[0])
        res = main(progname=progname, arguments=sys.argv[1:])
        sys.exit(res.value)
    except KeyboardInterrupt:
        sys.exit(EXIT_CODES.interrupt.value)


if __name__ == "__main__":
    # Run the script entrypoint if executed manually
    script_entrypoint()
