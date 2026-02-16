"""
Main entry point for the Offline Cyber Incident Response System.
Terminal-based SOC analyst assistant.
"""

import sys
from cli.shell import run_shell
from utils.logger import setup_logger, get_logger
from config.settings import get_settings

# Setup logging first
setup_logger()
logger = get_logger()
settings = get_settings()


def main():
    try:
        logger.info("=" * 70)
        logger.info(f"Starting {settings.app_name} v{settings.version}")
        logger.info("=" * 70)
        
        # Validate offline configuration
        offline_check = settings.validate_offline_mode()
        if offline_check['is_offline']:
            logger.info("System verified in offline mode")
        else:
            logger.warning("System not fully offline!")
            for issue in offline_check['issues']:
                logger.warning(f"  - {issue}")
        run_shell()
    except KeyboardInterrupt:
        logger.info("\nShutdown initiated by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
