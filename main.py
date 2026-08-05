#!/usr/bin/env python3
"""Main entry point for the Recon Forge framework."""

import asyncio
import argparse
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from core.orchestrator import ReconOrchestrator
from core.logger import setup_logger


async def main():
    """Main async entry point."""
    
    parser = argparse.ArgumentParser(
        description="Recon Forge - High-performance reconnaissance framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Enumerate subdomains (wildcard scope)
  python main.py -t example.com --mode wild
  python main.py -t *.example.com --mode wild

  # Specific domain mode (skip subdomain enumeration)
  python main.py -t target.com --mode domain

  # Targets file in domain mode
  python main.py -t targets.txt --mode domain -o program_scan

  # Auto-detect mode from input format (*.domain vs domain)
  python main.py -t targets.txt --mode auto

Target file format (targets.txt):
  # Comments start with hash
  *.example.com          # Wildcard - will enumerate subdomains
  nasa.gov               # Specific domain - no subdomain enumeration
  https://github.com     # URL - protocol stripped
  subdomain.target.com   # Specific domain - treated as single target
        """
    )
    
    parser.add_argument(
        "-t", "--target", 
        required=True, 
        help="Target domain, wildcard domain (*.example.com), or path to file with targets"
    )
    parser.add_argument(
        "-mode", "--mode",
        choices=['wild', 'wildcard', 'domain', 'specific', 'auto'],
        default='auto',
        help="Scan mode: wild/wildcard (enumerate subdomains), domain/specific (test given domain directly, skip subdomains), auto (detect from input)"
    )
    parser.add_argument(
        "-c", "--config", 
        help="Path to config file"
    )
    parser.add_argument(
        "-v", "--verbose", 
        action="store_true", 
        help="Verbose output"
    )
    parser.add_argument(
        "-o", "--output", 
        help="Custom output directory name (default: scan_TIMESTAMP)"
    )
    parser.add_argument(
        "--max-concurrent", 
        type=int, 
        default=1,
        help="Maximum number of targets to process concurrently (default: 1)"
    )
    parser.add_argument(
        "--js",
        action="store_true",
        help="Enable advanced JavaScript analysis module (download & scan JS files for secrets, endpoints, & DOM XSS)"
    )
    
    args = parser.parse_args()
    
    # Setup logger
    logger = setup_logger("main", verbose=args.verbose)
    
    try:
        # Create and run orchestrator with mode
        config_path = Path(args.config) if args.config else None
        orchestrator = ReconOrchestrator(
            args.target, 
            config_path, 
            args.output,
            mode=args.mode,
            enable_js=args.js
        )

        
        # Override max concurrent if specified
        if args.max_concurrent > 1:
            logger.info(f"Using max concurrent targets: {args.max_concurrent}")
        
        # Run reconnaissance
        results = await orchestrator.run()
        
        # Print final success message
        successful = sum(1 for r in results.values() if r is not None)
        total = len(results)
        
        logger.info(f"\n✨ Reconnaissance completed! ✨")
        logger.info(f"Successfully processed: {successful}/{total} targets")
        logger.info(f"Results saved to: {orchestrator.output_dir}")
        
        if successful < total:
            logger.warning(f"Failed targets: {total - successful}")
            logger.info("Check individual target logs for details")
        
    except KeyboardInterrupt:
        logger.warning("\n⚠️  Interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"❌ Fatal error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())