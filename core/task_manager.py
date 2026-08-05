"""Task manager for parallel module execution with dependency resolution."""

import asyncio
from typing import Dict, List, Set, Type, Any
from collections import defaultdict
from .context import ReconContext
from .logger import setup_logger
from modules.base_module import BaseModule


class TaskManager:
    """Manages parallel execution of modules with dependency resolution."""
    
    def __init__(self, context: ReconContext):
        self.context = context
        self.logger = setup_logger("task_manager")
        self.module_registry: Dict[str, Type[BaseModule]] = {}
        self.dependency_graph: Dict[str, Set[str]] = defaultdict(set)
        self.module_configs: Dict[str, Dict] = {}  # Store configs per module
        
    def register_module(self, name: str, module_class: Type[BaseModule], config: Dict = None) -> None:
        """Register a module with the task manager."""
        self.module_registry[name] = module_class
        self.module_configs[name] = config or {}
        
        # Get dependencies from module instance
        temp_instance = module_class()
        for dep in temp_instance.dependencies:
            self.dependency_graph[name].add(dep)
    
    def get_execution_order(self) -> List[str]:
        """Determine execution order using topological sort."""
        
        # Calculate in-degrees
        in_degree = defaultdict(int)
        all_modules = set(self.module_registry.keys())
        
        for module in all_modules:
            in_degree[module] = 0
        
        for module, deps in self.dependency_graph.items():
            for dep in deps:
                if dep in all_modules:
                    in_degree[module] += 1
        
        # Kahn's algorithm for topological sort
        queue = [module for module in all_modules if in_degree[module] == 0]
        execution_order = []
        
        while queue:
            module = queue.pop(0)
            execution_order.append(module)
            
            # Find modules that depend on this one
            for other_module, deps in self.dependency_graph.items():
                if module in deps:
                    in_degree[other_module] -= 1
                    if in_degree[other_module] == 0:
                        queue.append(other_module)
        
        if len(execution_order) != len(all_modules):
            self.logger.warning("Circular dependency detected in module graph")
        
        return execution_order
    
    async def execute_parallel(self, module_names: List[str]) -> Dict[str, Any]:
        """Execute multiple modules in parallel with progress indicators."""
        
        modules = []
        for name in module_names:
            if name in self.module_registry:
                module_instance = self.module_registry[name](self.module_configs.get(name, {}))
                modules.append(module_instance)
        
        if not modules:
            return {}
        
        # Show which modules are starting
        module_names_str = ', '.join([m.name for m in modules])
        self.logger.info(f"🚀 Starting {len(modules)} modules in parallel: {module_names_str}")
        
        # Execute all modules concurrently without timeouts
        tasks = [module.run(self.context) for module in modules]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results
        module_results = {}
        for module, result in zip(modules, results):
            if isinstance(result, Exception):
                self.logger.error(f"❌ Module {module.name} failed with exception: {result}")
                module_results[module.name] = {'success': False, 'error': str(result)}
            else:
                module_results[module.name] = {
                    'success': result.success,
                    'metadata': result.metadata,
                    'error': result.error
                }
                if result.success:
                    module.update_context(self.context, result)
                    # Show summary of what was found
                    if result.metadata:
                        if 'total_urls' in result.metadata:
                            self.logger.info(f"✅ {module.name}: found {result.metadata['total_urls']} URLs, {result.metadata.get('total_js', 0)} JS files")
                        elif 'total_subdomains' in result.metadata:
                            self.logger.info(f"✅ {module.name}: found {result.metadata['total_subdomains']} subdomains")
                        elif 'alive_count' in result.metadata:
                            self.logger.info(f"✅ {module.name}: resolved {result.metadata['alive_count']} domains")
                        elif 'total_live' in result.metadata:
                            self.logger.info(f"✅ {module.name}: found {result.metadata['total_live']} live URLs")
                        else:
                            self.logger.info(f"✅ {module.name}: completed successfully")
                elif result.metadata.get('skipped'):
                    self.logger.debug(f"⏭️ Module {module.name} skipped: {result.error}")
                else:
                    self.logger.warning(f"⚠️ Module {module.name} failed: {result.error}")
        
        return module_results
    
    async def run_pipeline(self) -> ReconContext:
        """Run the entire module pipeline with dependency resolution."""
        
        execution_order = self.get_execution_order()
        self.logger.info(f"📋 Execution order: {execution_order}")
        
        # Group modules by level (same level can run in parallel)
        levels = []
        processed = set()
        
        while len(processed) < len(execution_order):
            level = []
            for module in execution_order:
                if module in processed:
                    continue
                
                # Check if all dependencies are processed
                deps = self.dependency_graph.get(module, set())
                if all(dep in processed for dep in deps):
                    level.append(module)
            
            if not level:
                self.logger.error("Deadlock detected in dependency graph")
                break
            
            levels.append(level)
            processed.update(level)
        
        # Execute levels sequentially, modules within level in parallel
        for level_num, level_modules in enumerate(levels):
            self.logger.info(f"📌 Level {level_num + 1}/{len(levels)}: {', '.join(level_modules)}")
            
            # Special message for long-running modules
            if 'wayback' in level_modules:
                self.logger.info("⏳ Wayback Machine: This may take several minutes depending on domain count")
            if 'katana' in level_modules:
                self.logger.info("⏳ Katana Crawler: This may take several minutes depending on domain count")
            
            results = await self.execute_parallel(level_modules)
            
            # Check for failures
            for module_name, result in results.items():
                if not result.get('success', False) and not result.get('metadata', {}).get('skipped'):
                    self.logger.warning(f"⚠️ Module {module_name} failed: {result.get('error')}")
        
        self.logger.info("🎉 Pipeline execution completed!")
        return self.context