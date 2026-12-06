<?php
defined('_JEXEC') or die;
use Joomla\CMS\Dispatcher\ComponentDispatcherFactory;
use Joomla\CMS\Dispatcher\ComponentDispatcherFactoryInterface;
use Joomla\CMS\Extension\Component;
use Joomla\CMS\Extension\ComponentInterface;
use Joomla\CMS\MVC\Factory\MVCFactory;
use Joomla\CMS\MVC\Factory\MVCFactoryInterface;
use Joomla\DI\Container;
use Joomla\DI\ServiceProviderInterface;
return new class implements ServiceProviderInterface {
 public function register(Container $container): void {
  $container->registerServiceProvider(new MVCFactory('UAServer\Component\UABackdoor\Administrator'));
  $container->registerServiceProvider(new ComponentDispatcherFactory('UAServer\Component\UABackdoor'));
  $container->set(ComponentInterface::class, function(Container $container) {
   $component = new Component($container->get(ComponentDispatcherFactoryInterface::class));
   $component->setMVCFactory($container->get(MVCFactoryInterface::class));
   return $component;
  });
 }
};
