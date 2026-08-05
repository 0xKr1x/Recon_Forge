"""Main orchestrator for the reconnaissance pipeline."""

import asyncio
import json
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from .context import ReconContext
from .config_loader import ConfigLoader
from .task_manager import TaskManager
from .target_manager import TargetManager, Target
from .logger import setup_logger
from utils.file_utils import FileUtils

# Import all modules
from modules.subdomain.subfinder import SubfinderModule
from modules.subdomain.assetfinder import AssetfinderModule
from modules.subdomain.crtsh import CrtshModule
from modules.resolution.dnsx import DnsxModule
from modules.resolution.httpx import HttpxModule
from modules.processing.deduplicator import DeduplicatorModule
from modules.crawling.wayback import WaybackModule
from modules.crawling.katana import KatanaModule
from modules.processing.smart_finder import SmartFinderModule
from modules.processing.gf_patterns import GFPatternsModule
from modules.processing.kxss import KXSSModule
from modules.crawling.gau import GAUModule
from modules.processing.scoring_engine import ScoringEngineModule
from modules.js_analysis.js_analyzer import JSAnalyzerModule


class ReconOrchestrator:
    """Main orchestrator for running the reconnaissance pipeline."""
    
    def __init__(self, target_source: str, config_path: Optional[Path] = None, 
                 output_name: Optional[str] = None, mode: str = 'auto',
                 enable_js: bool = False):
        self.target_source = target_source
        self.config_loader = ConfigLoader(config_path)
        self.logger = setup_logger("orchestrator")
        self.target_manager = TargetManager()
        self.file_utils = FileUtils()
        self.output_name = output_name
        self.mode = mode  # 'wild', 'specific', or 'auto'
        self.enable_js = enable_js

        
        # Load targets
        self.targets = self.target_manager.load_targets(target_source)
        
        if not self.targets:
            raise ValueError(f"No valid targets found from source: {target_source}")
        
        # Apply mode to targets
        self._apply_mode_to_targets()
        
        # Display target statistics
        valid_targets = [t for t in self.targets if t.is_valid]
        wildcard_count = len([t for t in valid_targets if t.is_wildcard])
        specific_count = len([t for t in valid_targets if not t.is_wildcard])
        
        self.logger.info(f"Loaded {len(valid_targets)} valid targets from {target_source}")
        self.logger.info(f"  - Wildcard targets (subdomain enumeration): {wildcard_count}")
        self.logger.info(f"  - Specific targets (direct testing): {specific_count}")
        
        # Show first 5 targets as debug
        for target in valid_targets[:5]:
            self.logger.debug(f"  - {target.domain} (wildcard: {target.is_wildcard})")
        if len(valid_targets) > 5:
            self.logger.debug(f"  ... and {len(valid_targets) - 5} more")
        
        # Create output directory with custom name or timestamp
        if output_name:
            self.output_dir = Path("output") / output_name
        else:
            self.output_dir = Path("output") / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Store results for all targets
        self.all_results: Dict[str, ReconContext] = {}
    
    def _apply_mode_to_targets(self) -> None:
        """Apply the selected mode to all targets."""
        
        for target in self.targets:
            if not target.is_valid:
                continue
            
            if self.mode in ['wild', 'wildcard']:
                # Force all targets to be treated as wildcards
                target.is_wildcard = True
                self.logger.debug(f"Forcing wildcard mode for: {target.domain}")
            
            elif self.mode in ['domain', 'specific']:
                # Force all targets to be treated as specific domains (skip subdomain enumeration)
                target.is_wildcard = False
                self.logger.debug(f"Forcing specific domain mode for: {target.domain}")
            
            elif self.mode == 'auto':
                # Auto-detect based on input format (*.domain vs domain)
                pass

    
    async def run_single_target(self, target: Target) -> ReconContext:
        """Run reconnaissance for a single target."""
        
        self.logger.info(f"=" * 60)
        self.logger.info(f"Starting reconnaissance for target: {target.domain}")
        
        if target.is_wildcard:
            self.logger.info(f"Mode: WILDCARD - Will enumerate subdomains")
        else:
            self.logger.info(f"Mode: SPECIFIC - Testing only this domain (no subdomain enumeration)")
        
        self.logger.info(f"=" * 60)
        
        # Create context for this target
        context = ReconContext(target=target.domain)

        # Set output directory for real-time disk persistence
        if len([t for t in self.targets if t.is_valid]) == 1:
            context.output_dir = self.output_dir
        else:
            context.output_dir = self.output_dir / context.target
        context.output_dir.mkdir(parents=True, exist_ok=True)
        
        # For specific domains (non-wildcard), add the domain itself as a subdomain
        if not target.is_wildcard:
            context.add_subdomains('initial', [target.domain])
            self.logger.info(f"Added {target.domain} as the only target (no subdomain enumeration)")

        
        # Create task manager for this target
        task_manager = TaskManager(context)
        
        # Register modules based on target type
        self.register_modules(task_manager, target)
        
        start_time = datetime.now()
        
        try:
            # Run the pipeline without timeouts
            result_context = await task_manager.run_pipeline()
            
            elapsed_time = (datetime.now() - start_time).total_seconds()
            self.logger.info(f"Completed {target.domain} in {elapsed_time:.2f} seconds")
            
            # Generate outputs for this target
            await self.generate_target_outputs(result_context)
            
            return result_context
            
        except asyncio.CancelledError:
            self.logger.warning(f"Scan for {target.domain} was cancelled")
            raise
        except Exception as e:
            self.logger.error(f"Pipeline failed for {target.domain}: {e}", exc_info=True)
            raise
    
    async def run_batch(self) -> Dict[str, ReconContext]:
        """Run reconnaissance for multiple targets in batch."""
        
        valid_targets = [t for t in self.targets if t.is_valid]
        self.logger.info(f"Starting batch reconnaissance for {len(valid_targets)} targets")
        
        # Run targets sequentially to avoid resource exhaustion
        results = {}
        
        for i, target in enumerate(valid_targets, 1):
            self.logger.info(f"Processing target {i}/{len(valid_targets)}: {target.domain}")
            
            try:
                result = await self.run_single_target(target)
                results[target.domain] = result
            except Exception as e:
                self.logger.error(f"Failed to process {target.domain}: {e}")
                results[target.domain] = None
        
        self.all_results = results
        
        # Generate consolidated outputs
        await self.generate_consolidated_outputs()
        
        return results
    
    async def run(self) -> Dict[str, ReconContext]:
        """Main entry point - runs reconnaissance for all targets."""
        
        valid_targets = [t for t in self.targets if t.is_valid]
        
        if len(valid_targets) == 1:
            # Single target mode
            result = await self.run_single_target(valid_targets[0])
            self.all_results[valid_targets[0].domain] = result
        else:
            # Batch mode with multiple targets
            await self.run_batch()
        
        # Print summary
        self.print_summary()
        
        return self.all_results
    
    def register_modules(self, task_manager: TaskManager, target: Target = None) -> None:
        """Register all available modules with the task manager."""
        
        # For specific domains (non-wildcard), skip subdomain enumeration
        if target and not target.is_wildcard:
            self.logger.info("Skipping subdomain enumeration for specific domain")
            # Register only necessary modules for specific domains
            # Note: For specific mode, we manually added the domain to context.subdomains
            # So we can start directly with deduplicator
            task_manager.register_module('deduplicator', DeduplicatorModule)
            task_manager.register_module('dnsx', DnsxModule)
            task_manager.register_module('wayback', WaybackModule)
            task_manager.register_module('gau', GAUModule)
            task_manager.register_module('httpx', HttpxModule)
            task_manager.register_module('katana', KatanaModule)
            task_manager.register_module('smart_finder', SmartFinderModule)
            task_manager.register_module('gf_patterns', GFPatternsModule)
            task_manager.register_module('kxss', KXSSModule)
            task_manager.register_module('scoring_engine', ScoringEngineModule)
            if self.enable_js:
                self.logger.info("⚡ Enabling advanced JavaScript analysis module (--js flag active)")
                task_manager.register_module('js_analyzer', JSAnalyzerModule)
        else:
            # For wildcard domains, run full enumeration
            task_manager.register_module('subfinder', SubfinderModule)
            task_manager.register_module('assetfinder', AssetfinderModule)
            task_manager.register_module('crtsh', CrtshModule)
            task_manager.register_module('deduplicator', DeduplicatorModule)
            task_manager.register_module('dnsx', DnsxModule)
            task_manager.register_module('wayback', WaybackModule)
            task_manager.register_module('gau', GAUModule)
            task_manager.register_module('httpx', HttpxModule)
            task_manager.register_module('katana', KatanaModule)
            task_manager.register_module('smart_finder', SmartFinderModule)
            task_manager.register_module('gf_patterns', GFPatternsModule)
            task_manager.register_module('kxss', KXSSModule)
            task_manager.register_module('scoring_engine', ScoringEngineModule)
            if self.enable_js:
                self.logger.info("⚡ Enabling advanced JavaScript analysis module (--js flag active)")
                task_manager.register_module('js_analyzer', JSAnalyzerModule)
        
        self.logger.debug(f"Registered {len(task_manager.module_registry)} modules")

    
    async def generate_target_outputs(self, context: ReconContext) -> None:
        """Generate output files for a single target."""
        
        # For single target, save directly in output dir without subfolder
        if len([t for t in self.targets if t.is_valid]) == 1:
            target_dir = self.output_dir
        else:
            target_dir = self.output_dir / context.target
        
        target_dir.mkdir(parents=True, exist_ok=True)
        
        # JSON output
        json_path = target_dir / "results.json"
        with open(json_path, 'w') as f:
            json.dump(context.to_dict(), f, indent=2)
        
        # Text outputs
        text_outputs = {
            'subdomains.txt': list(context.subdomains),
            'alive.txt': list(context.alive_domains) if context.alive_domains else [],
            'allurls.txt': list(context.urls),
            'js.txt': list(context.js_files),
            'params.txt': list(context.params),
        }
        
        for filename, data in text_outputs.items():
            if data:
                filepath = target_dir / filename
                with open(filepath, 'w') as f:
                    f.write('\n'.join(sorted(data)))
        
        # Generate smart finder reports if available
        if 'smart_findings' in context.module_results:
            findings = context.module_results['smart_findings']
            
            # Save sensitive files
            if findings.get('sensitive_files'):
                filepath = target_dir / "sensitive_files.txt"
                with open(filepath, 'w') as f:
                    for item in findings['sensitive_files']:
                        f.write(f"[{item['category'].upper()}] {item['url']}\n")
                self.logger.debug(f"Saved {len(findings['sensitive_files'])} sensitive files")
            
            # Save interesting URLs
            if findings.get('interesting_urls'):
                filepath = target_dir / "interesting_urls.txt"
                with open(filepath, 'w') as f:
                    for item in findings['interesting_urls']:
                        category = item.get('category', 'other').upper()
                        f.write(f"[{category}] {item['url']}\n")
                self.logger.debug(f"Saved {len(findings['interesting_urls'])} interesting URLs")
            
            # Save high-value endpoints
            if findings.get('high_value_endpoints'):
                filepath = target_dir / "high_value_endpoints.txt"
                with open(filepath, 'w') as f:
                    for item in findings['high_value_endpoints']:
                        f.write(f"{item['url']}\n")
                self.logger.debug(f"Saved {len(findings['high_value_endpoints'])} high-value endpoints")
            
            # Save API endpoints
            if findings.get('api_endpoints'):
                filepath = target_dir / "api_endpoints.txt"
                with open(filepath, 'w') as f:
                    for item in findings['api_endpoints']:
                        f.write(f"{item['url']}\n")
                self.logger.debug(f"Saved {len(findings['api_endpoints'])} API endpoints")
            
            # Save admin panels
            if findings.get('admin_panels'):
                filepath = target_dir / "admin_panels.txt"
                with open(filepath, 'w') as f:
                    for item in findings['admin_panels']:
                        f.write(f"{item['url']}\n")
                self.logger.debug(f"Saved {len(findings['admin_panels'])} admin panels")
            
            # Save exposed configs
            if findings.get('exposed_configs'):
                filepath = target_dir / "exposed_configs.txt"
                with open(filepath, 'w') as f:
                    for item in findings['exposed_configs']:
                        f.write(f"{item['url']}\n")
                self.logger.debug(f"Saved {len(findings['exposed_configs'])} exposed configs")
            
            # Save statistics
            if findings.get('statistics'):
                filepath = target_dir / "smart_finder_stats.json"
                with open(filepath, 'w') as f:
                    json.dump(findings['statistics'], f, indent=2)
        
        # Generate GF patterns reports
        if 'gf_findings' in context.module_results:
            gf_data = context.module_results['gf_findings']
            
            # Get the findings data
            if isinstance(gf_data, dict) and 'data' in gf_data:
                findings = gf_data['data'].get('findings', {})
                gf_stats = gf_data['data'].get('statistics', {})
            else:
                findings = gf_data.get('findings', {})
                gf_stats = gf_data.get('statistics', {})
            
            # Create individual files for each vulnerability type
            vulnerability_files = {
                'xss': 'xss.txt',
                'sqli': 'sqli.txt',
                'lfi': 'lfi.txt',
                'rce': 'rce.txt',
                'ssrf': 'ssrf.txt',
                'redirect': 'redirect.txt',
                'ssti': 'ssti.txt',
                'idor': 'idor.txt',
                'debug_logic': 'debug_logic.txt',
                'interestingparams': 'interestingparams.txt'
            }
            
            for pattern_name, filename in vulnerability_files.items():
                if pattern_name in findings and findings[pattern_name]:
                    filepath = target_dir / filename
                    with open(filepath, 'w') as f:
                        for vuln in findings[pattern_name]:
                            f.write(f"{vuln['url']}\n")
                    self.logger.debug(f"Saved {len(findings[pattern_name])} {pattern_name.upper()} findings to {filename}")
            
            # Create interestingparams.json (special format)
            if findings.get('interestingparams'):
                params_file = target_dir / "interestingparams.json"
                with open(params_file, 'w') as f:
                    # Convert to serializable format
                    params_data = []
                    for item in findings['interestingparams']:
                        params_data.append({
                            'url': item['url'],
                            'pattern': item.get('pattern', 'interestingparams'),
                            'type': item.get('type', 'gf_match')
                        })
                    json.dump(params_data, f, indent=2)
                self.logger.debug(f"Saved interestingparams to JSON")
            
            # Save consolidated report
            if gf_stats:
                stats_file = target_dir / "gf_statistics.json"
                with open(stats_file, 'w') as f:
                    json.dump(gf_stats, f, indent=2)
                self.logger.info(f"Saved GF statistics to gf_statistics.json")
                total_vulns = gf_stats.get('total_findings', 0)
                if total_vulns > 0:
                    self.logger.info(f"🎯 GF found {total_vulns} potential vulnerabilities")
        
        # Generate KXSS reports
        if 'kxss_findings' in context.module_results:
            kxss_data = context.module_results['kxss_findings']
            
            # Get the findings data
            if isinstance(kxss_data, dict) and 'data' in kxss_data:
                findings_data = kxss_data['data']
            else:
                findings_data = kxss_data
            
            # Save raw KXSS output
            if findings_data.get('raw_output'):
                filepath = target_dir / "kxss_output.txt"
                with open(filepath, 'w') as f:
                    f.write('\n'.join(findings_data['raw_output']))
                self.logger.debug(f"Saved KXSS raw output to kxss_output.txt")
            
            # Save confirmed reflective XSS
            if findings_data.get('confirmed_reflections'):
                filepath = target_dir / "kxss_confirmed.txt"
                with open(filepath, 'w') as f:
                    for finding in findings_data['confirmed_reflections']:
                        f.write(f"{finding}\n")
                self.logger.info(f"🎯 Saved {len(findings_data['confirmed_reflections'])} confirmed reflective XSS to kxss_confirmed.txt")
            
            # Save statistics
            if findings_data.get('statistics'):
                filepath = target_dir / "kxss_statistics.json"
                with open(filepath, 'w') as f:
                    json.dump(findings_data['statistics'], f, indent=2)
                self.logger.debug(f"Saved KXSS statistics")
                confirmed = findings_data['statistics'].get('confirmed_reflective', 0)
                if confirmed > 0:
                    self.logger.info(f"🎯 Total confirmed reflective XSS: {confirmed}")
        
        # Generate Scoring Engine reports
        if 'scored_urls' in context.module_results:
            scored_urls = context.module_results['scored_urls']
            priority_targets = context.module_results.get('priority_targets', [])
            
            # Save priority targets (top 50)
            if priority_targets:
                # Text format
                filepath = target_dir / "priority_targets.txt"
                with open(filepath, 'w') as f:
                    f.write("=" * 80 + "\n")
                    f.write("PRIORITY TARGETS (Highest Scoring URLs)\n")
                    f.write("=" * 80 + "\n\n")
                    for i, target in enumerate(priority_targets, 1):
                        f.write(f"[{target['score']}] {target['url']}\n")
                        f.write(f"     Tags: {', '.join(target['tags'][:5])}\n")
                        f.write(f"     Reasons: {', '.join(target['reasons'][:3])}\n")
                        f.write("-" * 80 + "\n")
                self.logger.info(f"🎯 Saved {len(priority_targets)} priority targets to priority_targets.txt")
                
                # JSON format
                json_path = target_dir / "priority_targets.json"
                with open(json_path, 'w') as f:
                    json.dump(priority_targets, f, indent=2)
                self.logger.debug(f"Saved priority targets to JSON")
            
            # Save all scored URLs
            if scored_urls:
                filepath = target_dir / "all_scored_urls.json"
                with open(filepath, 'w') as f:
                    json.dump(scored_urls, f, indent=2)
                self.logger.debug(f"Saved {len(scored_urls)} scored URLs to all_scored_urls.json")
                
                # Save scoring statistics
                if 'scoring_engine' in context.module_results:
                    scoring_data = context.module_results['scoring_engine']
                    if isinstance(scoring_data, dict) and 'statistics' in scoring_data:
                        filepath = target_dir / "scoring_statistics.json"
                        with open(filepath, 'w') as f:
                            json.dump(scoring_data['statistics'], f, indent=2)
                        self.logger.debug(f"Saved scoring statistics")
        
        # Statistics
        stats = context.get_statistics()
        stats_path = target_dir / "statistics.json"
        with open(stats_path, 'w') as f:
            json.dump(stats, f, indent=2)
        
        self.logger.info(f"Saved results for {context.target} to {target_dir}")
    
    async def generate_consolidated_outputs(self) -> None:
        """Generate consolidated outputs for all targets."""
        
        self.logger.info("Generating consolidated outputs")
        
        consolidated = {
            'all_subdomains': set(),
            'all_urls': set(),
            'all_js_files': set(),
            'all_params': set(),
            'gf_findings': {},
            'kxss_findings': [],
            'priority_targets': [],
            'targets': {}
        }
        
        for domain, context in self.all_results.items():
            if context is None:
                continue
            
            consolidated['all_subdomains'].update(context.subdomains)
            consolidated['all_urls'].update(context.urls)
            consolidated['all_js_files'].update(context.js_files)
            consolidated['all_params'].update(context.params)
            
            consolidated['targets'][domain] = context.get_statistics()
            
            # Collect GF findings
            if 'gf_findings' in context.module_results:
                gf_data = context.module_results['gf_findings']
                if isinstance(gf_data, dict) and 'data' in gf_data:
                    findings = gf_data['data'].get('findings', {})
                    for pattern, vulns in findings.items():
                        if pattern not in consolidated['gf_findings']:
                            consolidated['gf_findings'][pattern] = []
                        consolidated['gf_findings'][pattern].extend(vulns)
            
            # Collect KXSS findings
            if 'kxss_findings' in context.module_results:
                kxss_data = context.module_results['kxss_findings']
                if isinstance(kxss_data, dict) and 'data' in kxss_data:
                    findings = kxss_data['data'].get('confirmed_reflections', [])
                    consolidated['kxss_findings'].extend(findings)
            
            # Collect priority targets
            if 'priority_targets' in context.module_results:
                priority = context.module_results['priority_targets']
                if isinstance(priority, list):
                    consolidated['priority_targets'].extend(priority)
        
        # Save consolidated data
        for name, data in [
            ('all_subdomains.txt', consolidated['all_subdomains']),
            ('all_urls.txt', consolidated['all_urls']),
            ('all_js_files.txt', consolidated['all_js_files']),
            ('all_params.txt', consolidated['all_params'])
        ]:
            if data:
                filepath = self.output_dir / name
                with open(filepath, 'w') as f:
                    f.write('\n'.join(sorted(data)))
                self.logger.debug(f"Saved {len(data)} entries to {name}")
        
        # Save consolidated GF findings
        if consolidated['gf_findings']:
            for pattern, vulns in consolidated['gf_findings'].items():
                filepath = self.output_dir / f"consolidated_{pattern}.txt"
                unique_urls = set()
                for vuln in vulns:
                    if isinstance(vuln, dict):
                        unique_urls.add(vuln.get('url', ''))
                    else:
                        unique_urls.add(str(vuln))
                with open(filepath, 'w') as f:
                    f.write('\n'.join(sorted(unique_urls)))
                self.logger.debug(f"Saved {len(unique_urls)} consolidated {pattern} findings")
        
        # Save consolidated KXSS findings
        if consolidated['kxss_findings']:
            filepath = self.output_dir / "consolidated_kxss_confirmed.txt"
            with open(filepath, 'w') as f:
                for finding in consolidated['kxss_findings']:
                    f.write(f"{finding}\n")
            self.logger.info(f"Saved {len(consolidated['kxss_findings'])} consolidated confirmed XSS findings")
        
        # Save consolidated priority targets
        if consolidated['priority_targets']:
            # Sort by score descending
            consolidated['priority_targets'].sort(key=lambda x: x.get('score', 0), reverse=True)
            
            # Save text format
            filepath = self.output_dir / "consolidated_priority_targets.txt"
            with open(filepath, 'w') as f:
                f.write("=" * 80 + "\n")
                f.write("CONSOLIDATED PRIORITY TARGETS (All Targets)\n")
                f.write("=" * 80 + "\n\n")
                for i, target in enumerate(consolidated['priority_targets'][:100], 1):
                    f.write(f"[{target['score']}] {target['url']}\n")
                    f.write(f"     Tags: {', '.join(target.get('tags', [])[:5])}\n")
                    f.write("-" * 80 + "\n")
            self.logger.info(f"Saved {len(consolidated['priority_targets'])} consolidated priority targets")
            
            # Save JSON format
            json_path = self.output_dir / "consolidated_priority_targets.json"
            with open(json_path, 'w') as f:
                json.dump(consolidated['priority_targets'][:100], f, indent=2)
        
        # Save consolidated JSON
        consolidated_json = {
            'scan_timestamp': datetime.now().isoformat(),
            'output_directory': str(self.output_dir),
            'total_targets': len(self.all_results),
            'statistics': {
                'total_subdomains': len(consolidated['all_subdomains']),
                'total_urls': len(consolidated['all_urls']),
                'total_js_files': len(consolidated['all_js_files']),
                'total_params': len(consolidated['all_params'])
            },
            'targets': consolidated['targets']
        }
        
        json_path = self.output_dir / "consolidated_results.json"
        with open(json_path, 'w') as f:
            json.dump(consolidated_json, f, indent=2)
        
        self.logger.info(f"Consolidated outputs saved to {self.output_dir}")
    
    def print_summary(self) -> None:
        """Print execution summary."""
        
        self.logger.info("=" * 60)
        self.logger.info("RECONNAISSANCE SUMMARY")
        self.logger.info("=" * 60)
        
        total_subdomains = 0
        total_urls = 0
        total_js = 0
        total_vulnerabilities = 0
        total_confirmed_xss = 0
        total_priority_targets = 0
        successful_targets = 0
        
        for domain, context in self.all_results.items():
            if context is None:
                self.logger.warning(f"❌ {domain}: FAILED")
            else:
                stats = context.get_statistics()
                total_subdomains += stats['total_subdomains']
                total_urls += stats['total_urls']
                total_js += stats['js_files']
                successful_targets += 1
                
                # Count vulnerabilities from GF
                vuln_count = 0
                if 'gf_findings' in context.module_results:
                    gf_data = context.module_results['gf_findings']
                    if isinstance(gf_data, dict) and 'data' in gf_data:
                        vuln_count = gf_data['data'].get('total_findings', 0)
                    total_vulnerabilities += vuln_count
                
                # Count confirmed XSS from KXSS
                xss_count = 0
                if 'kxss_findings' in context.module_results:
                    kxss_data = context.module_results['kxss_findings']
                    if isinstance(kxss_data, dict) and 'data' in kxss_data:
                        xss_count = kxss_data['data'].get('statistics', {}).get('confirmed_reflective', 0)
                    total_confirmed_xss += xss_count
                
                # Count priority targets
                priority_count = 0
                if 'priority_targets' in context.module_results:
                    priority_count = len(context.module_results['priority_targets'])
                    total_priority_targets += priority_count
                
                self.logger.info(f"✅ {domain}: {stats['total_subdomains']} subdomains, {stats['total_urls']} URLs, {stats['js_files']} JS files, {vuln_count} potential vulns, {xss_count} confirmed XSS, {priority_count} priority targets")
        
        self.logger.info("-" * 60)
        self.logger.info(f"Total targets processed: {successful_targets}/{len(self.all_results)}")
        self.logger.info(f"Total unique subdomains: {total_subdomains}")
        self.logger.info(f"Total unique URLs: {total_urls}")
        self.logger.info(f"Total JavaScript files: {total_js}")
        self.logger.info(f"Total potential vulnerabilities (GF): {total_vulnerabilities}")
        self.logger.info(f"Total confirmed reflective XSS (KXSS): {total_confirmed_xss}")
        self.logger.info(f"Total priority targets (Scoring Engine): {total_priority_targets}")
        self.logger.info(f"Output directory: {self.output_dir}")
        self.logger.info("=" * 60)