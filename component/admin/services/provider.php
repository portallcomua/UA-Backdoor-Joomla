<?php
defined('_JEXEC') or die;
use Joomla\CMS\Dispatcher\ComponentDispatcherFactory;
use Joomla\CMS\Extension\Component;
use Joomla\CMS\Extension\ComponentInterface;
use Joomla\CMS\MVC\Factory\MVCFactory;
use Joomla\DI\Container;
use Joomla\DI\ServiceProviderInterface;
return new class implements ServiceProviderInterface {
 public function register(Container $container): void {
  $container->registerServiceProvider(new MVCFactory('UAServer\Component\UABackdoor'));
  $container->registerServiceProvider(new ComponentDispatcherFactory('UAServer\Component\UABackdoor'));
  $container->set(ComponentInterface::class, function(Container $container){ return new Component($container->get(ComponentDispatcherFactory::class)); });
 }
};
